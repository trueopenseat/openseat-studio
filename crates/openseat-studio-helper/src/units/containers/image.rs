//! Bringing an image into the storage of a person (CNTR-01, HLPR-05).

use super::super::bus::{Phase, Property, Refusal};
use super::super::host::{POLL, group_of};
use super::super::template::{self, strings};
use super::ask::Call;
use super::engine::{Engine, ready};
use super::places::Kind;
use super::{command, storage};
use openseat_studio_types::error::{ErrorCode, Result};
use openseat_studio_types::helper::{ImagePull, ImageState};
use openseat_studio_types::identity::PosixIdentity;
use openseat_studio_types::image::ImageRef;
use openseat_studio_types::names;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// How long an answer waits for a job that ends at once, as one does whose
/// registry does not exist.
const MOMENT: Duration = Duration::from_millis(500);

fn answer(state: ImageState) -> ImagePull {
    ImagePull {
        state,
        reason: None,
    }
}

/// What a job is about: an image under one mapping of the person. Each
/// mapping has a copy of the image of its own.
fn key(image: &ImageRef, ids: Option<(u32, u32)>) -> String {
    let mut about = format!("{image}\nrootless\n");
    if let Some((uid, gid)) = ids {
        about.push_str(&format!("{uid}:{gid}\n"));
    }
    let digest = Sha256::digest(about.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// The unit of a job, with a directory of its own for what it writes on the
/// way. Podman takes away what it wrote only where it ends by itself, so the
/// directory goes after the job however it ended, and before the next one:
/// the host can have gone down with it. All of it is done as the person.
fn unit_of(who: &PosixIdentity, job: &str, key: &str, argv: &[String]) -> Vec<Property> {
    let dir = storage::data_dir(&who.name).join(format!("pull-{key}"));
    let dir = dir.display().to_string();
    let away = ["/usr/bin/rm", "-rf", "--one-file-system", "--", &dir].map(String::from);
    let make = ["/usr/bin/install", "-d", "-m", "0700", "--", &dir].map(String::from);
    let mut environment = command::environment(who);
    environment.retain(|v| !v.starts_with("TMPDIR="));
    environment.push(format!("TMPDIR={dir}"));
    let mut unit = command::job(who, job, argv);
    unit.retain(|(name, _)| *name != "Environment");
    unit.extend([
        ("Environment", strings(environment)),
        ("ExecStartPre", template::command(&away)),
        ("ExecStartPre", template::command(&make)),
        ("ExecStopPost", template::command(&away)),
    ]);
    unit
}

impl Engine {
    pub async fn pull(
        &self,
        who: &PosixIdentity,
        image: &ImageRef,
        ids: Option<(u32, u32)>,
        deadline: Instant,
    ) -> Result<ImagePull> {
        let code = ErrorCode::LauncherUnavailable;
        let unavailable = |e: Refusal| e.into_error(code);
        let _place = self.places.enter(Kind::Reads, who.uid)?;
        ready(&self.host, who, code).await?;
        let key = key(image, ids);
        let job = format!("openseat-studio-j-pull-{}-{key}.service", who.uid);
        if let Some(unit) = self.host.bus.unit(&job).await.map_err(unavailable)? {
            if unit.phase() != Phase::Ended {
                return Ok(answer(ImageState::Pulling));
            }
            // It failed, for one that succeeded is forgotten at once.
            let words = self.host.last_words(&job, &unit).await;
            self.host.discard(&job, deadline).await;
            tracing::warn!(%image, ?words, "an image was not brought");
            return Ok(ImagePull {
                state: ImageState::Failed,
                reason: Some(reason(&words, unit.ended().0)),
            });
        }
        let ask = self.ask(Call::new(deadline, code));
        let ready = format!("{}:{key}", names::READY_IMAGE);
        let same = [
            "image",
            "inspect",
            "--format={{.Id}}",
            &ready,
            image.as_str(),
        ];
        let known = ask.podman(who, &same.map(String::from)).await?;
        if known.status == Some(0) {
            let text = String::from_utf8_lossy(&known.text);
            let ids: Vec<&str> = text.split_whitespace().collect();
            if let [one, other] = ids[..]
                && one == other
            {
                return Ok(answer(ImageState::Present));
            }
        }
        let argv = command::pull(who, image, &ready, ids);
        match self
            .host
            .bus
            .start(&job, &unit_of(who, &job, &key, &argv))
            .await
        {
            // Another request was first.
            Ok(()) | Err(Refusal::Exists) => {}
            Err(e) => return Err(unavailable(e)),
        }
        tracing::info!(%image, uid = who.uid, "an image is brought");
        let answer_at = Instant::now() + MOMENT;
        // It clears away what an earlier one left before Podman runs, which
        // can take longer than this answer. Its group is there from the
        // start. A job that has ended needs no limit, and the next request
        // says why it did.
        while Instant::now() < answer_at {
            let unit = self.host.bus.unit(&job).await.map_err(unavailable)?;
            if let Some(group) = unit.as_ref().and_then(group_of) {
                command::bound_groups(&group)?;
                break;
            }
            tokio::time::sleep(POLL).await;
        }
        tokio::time::sleep_until(answer_at.into()).await;
        Ok(answer(ImageState::Pulling))
    }
}

/// The last words of the job, for the person who waits.
fn reason(words: &[String], status: Option<i32>) -> String {
    match words.last() {
        Some(last) => last.clone(),
        None => match status {
            Some(status) => format!("the job ended with the status {status}"),
            None => "the job was ended".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::template::tests::spec;
    use super::*;

    /// What a pull that is killed has written goes with it.
    #[test]
    fn a_job_has_a_directory_that_goes_after_it() {
        let who = spec().identity;
        let unit = unit_of(&who, "j.service", "00ff", &["/bin/true".to_owned()]);
        let of = |name: &str| {
            let all = unit.iter().filter(|(n, _)| *n == name);
            all.map(|(_, v)| format!("{v:?}")).collect::<Vec<_>>()
        };
        let dir = storage::data_dir(&who.name).join("pull-00ff");
        let dir = dir.display().to_string();
        let environment = of("Environment");
        assert_eq!(environment.len(), 1);
        assert_eq!(environment[0].matches("TMPDIR=").count(), 1);
        assert!(environment[0].contains(&format!("TMPDIR={dir}\"")));
        for name in ["ExecStartPre", "ExecStopPost"] {
            let first = &of(name)[0];
            assert!(
                first.contains("/usr/bin/rm") && first.contains(&dir),
                "{first}"
            );
        }
        assert!(of("ExecStartPre")[1].contains("/usr/bin/install"));
    }

    /// The key names a job and an image, and every mapping has its own.
    #[test]
    fn a_job_is_named_by_the_image_and_the_mapping() {
        let of = |image: &str, ids| key(&ImageRef::parse(image).unwrap(), ids);
        let one = of("registry.example/a:1", None);
        assert_eq!(one.len(), 16);
        assert_eq!(one, of("registry.example/a:1", None));
        let others = [
            of("registry.example/a:2", None),
            of("registry.example/a:1", Some((33, 33))),
            of("registry.example/a:1", Some((33, 34))),
        ];
        assert!(!others.contains(&one));
        assert_ne!(others[1], others[2]);
    }

    #[test]
    fn a_failure_has_a_reason() {
        let words = ["one".to_owned(), "no such image".to_owned()];
        assert_eq!(reason(&words, Some(125)), "no such image");
        assert!(reason(&[], Some(125)).contains("125"));
        assert!(!reason(&[], None).is_empty());
    }
}
