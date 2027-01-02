//! CHK-LIFE-03 for a cluster: the image with the agent, and the way from here
//! to `agent.url` with the trust that an agent has there.

use super::Findings;
use crate::kubernetes::{KubernetesLauncher, client};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kube::client::Body;
use openseat_studio_types::config::Endpoint;
use openseat_studio_types::launcher::ProbeResult;
use std::time::{Duration, Instant};

/// How long the name, the connection and the handshake may take together.
const LIMIT: Duration = Duration::from_secs(10);
const FIX: &str = "let the name of agent.url lead to the Studio, and let agent.trust_anchor hold the \
     certificate that the listener there shows, or its authority";

pub(super) async fn probe(launcher: &KubernetesLauncher, deadline: Instant) -> ProbeResult {
    let mut out = Findings::default();
    // The configuration takes an image by its digest alone.
    out.ok(format!(
        "the agent comes with the image {}, and its version is judged when it connects",
        launcher.config().agent_image
    ));
    let deadline = deadline.min(Instant::now() + LIMIT);
    match &launcher.settings.endpoint {
        None => out.not_run("agent.url is not set", "set agent.url and agent.trust_anchor"),
        Some(there) => match reach(there, deadline).await {
            Ok(()) => out.ok(format!(
                "{} answers, and its certificate verifies with agent.trust_anchor alone; this was \
                 tried from where check runs and not from a session pod, which the network test shows",
                there.url.as_str()
            )),
            Err(why) => out.problem(format!("the way to {}: {why}", there.url.as_str()), FIX),
        },
    }
    out.result("CHK-LIFE-03", launcher.name())
}

/// Opens TLS to the listener. Whatever it answers then, the name resolved and
/// the certificate is right.
async fn reach(there: &Endpoint, deadline: Instant) -> Result<(), String> {
    let uri: http::Uri = there.url.as_str().parse().map_err(|_| "it is no URL")?;
    // The client of the cluster with other roots and no account. Another TLS
    // library here would be one more to keep.
    let mut config = kube::Config::new(uri);
    config.root_cert = Some(anchors(&there.trust_anchor));
    config.connect_timeout = Some(LIMIT);
    config.default_retry = false;
    let client = kube::Client::try_from(config).map_err(|e| client::told(&e))?;
    let client = client::bounded(&client, deadline, client::MOST);
    let question = http::Request::head("/").body(Body::empty());
    let question = question.map_err(|e| e.to_string())?;
    match client.send(question).await {
        Ok(_) => Ok(()),
        Err(e) if client::is_late(&e) => Err(format!(
            "there was no answer within {} seconds",
            LIMIT.as_secs()
        )),
        Err(e) => Err(client::told(&e)),
    }
}

/// The certificates as DER. The configuration has looked at their form.
fn anchors(pem: &str) -> Vec<Vec<u8>> {
    let blocks = pem.split("-----BEGIN CERTIFICATE-----").skip(1);
    let bodies = blocks.filter_map(|b| b.split("-----END").next());
    let text = bodies.map(|b| b.split_whitespace().collect::<String>());
    text.filter_map(|t| STANDARD.decode(t).ok()).collect()
}
