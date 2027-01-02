//! Rows on their way from one store into another.

use crate::repo::unavailable;
use openseat_studio_types::error::Result;
use sqlx::sqlite::{SqlitePool, SqliteRow};
use sqlx::{AssertSqlSafe, Row, TypeInfo, ValueRef};

/// How many rows go at once.
pub(crate) const PART: usize = 200;

/// The three kinds of columns that the schema has (DATA-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Number,
    Text,
    Bytes,
}

impl Kind {
    fn of(declared: &str) -> Self {
        match declared {
            "TEXT" => Self::Text,
            "BYTEA" | "BLOB" => Self::Bytes,
            _ => Self::Number,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cell {
    Null,
    Number(i64),
    Text(String),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Column {
    pub(crate) name: String,
    pub(crate) kind: Kind,
}

#[derive(Clone, Debug)]
pub(crate) struct Table {
    pub(crate) name: String,
    pub(crate) columns: Vec<Column>,
}

/// A table with its rows.
pub(crate) struct Rows {
    pub(crate) table: Table,
    pub(crate) rows: Vec<Vec<Cell>>,
}

/// A name as SQL writes it.
pub(crate) fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The tables of a SQLite store, each after those that it names.
pub(crate) async fn tables(pool: &SqlitePool) -> Result<Vec<Table>> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY rowid",
    )
    .fetch_all(pool)
    .await
    .map_err(unavailable)?;
    let mut tables = Vec::with_capacity(names.len());
    for name in names {
        let rows = sqlx::query("SELECT name, type FROM pragma_table_info($1) ORDER BY cid")
            .bind(&name)
            .fetch_all(pool)
            .await
            .map_err(unavailable)?;
        let columns = rows.iter().map(|row| {
            Ok(Column {
                name: row.try_get("name")?,
                kind: Kind::of(row.try_get("type")?),
            })
        });
        tables.push(Table {
            name,
            columns: columns.collect::<sqlx::Result<_>>().map_err(unavailable)?,
        });
    }
    Ok(tables)
}

/// Some rows of a table in the order of their writing, after the row that the
/// number names. It gives the number of the last one too.
pub(crate) async fn read(
    pool: &SqlitePool,
    table: &Table,
    after: i64,
) -> Result<(Vec<Vec<Cell>>, i64)> {
    let columns: Vec<_> = table.columns.iter().map(|c| quoted(&c.name)).collect();
    let sql = format!(
        "SELECT rowid, {} FROM {} WHERE rowid > $1 ORDER BY rowid LIMIT {PART}",
        columns.join(", "),
        quoted(&table.name)
    );
    // The names are those of the file, in quotes.
    let rows = sqlx::query(AssertSqlSafe(sql))
        .bind(after)
        .fetch_all(pool)
        .await
        .map_err(unavailable)?;
    let last = match rows.last() {
        Some(row) => row.try_get(0).map_err(unavailable)?,
        None => after,
    };
    let cells = |row: &SqliteRow| {
        (0..table.columns.len())
            .map(|at| cell(row, at + 1))
            .collect::<sqlx::Result<Vec<_>>>()
    };
    let rows = rows.iter().map(cells).collect::<sqlx::Result<_>>();
    Ok((rows.map_err(unavailable)?, last))
}

/// A value by what it is, and not by what its column says.
fn cell(row: &SqliteRow, at: usize) -> sqlx::Result<Cell> {
    let raw = row.try_get_raw(at)?;
    if raw.is_null() {
        return Ok(Cell::Null);
    }
    let kind = raw.type_info().name().to_owned();
    match kind.as_str() {
        "INTEGER" => row.try_get_unchecked(at).map(Cell::Number),
        "TEXT" => row.try_get_unchecked(at).map(Cell::Text),
        "BLOB" => row.try_get_unchecked(at).map(Cell::Bytes),
        other => Err(sqlx::Error::Protocol(format!(
            "a column holds a value of the kind {other}"
        ))),
    }
}

/// The rows of a dump in the text form of `COPY`.
pub(crate) fn of_copy(text: &str) -> Result<Vec<Rows>> {
    let mut found = Vec::new();
    let mut lines = text.split('\n');
    while let Some(line) = lines.next() {
        let Some(head) = line
            .strip_prefix("COPY openseat_studio.")
            .and_then(|rest| rest.strip_suffix(") FROM stdin;"))
        else {
            continue;
        };
        let (name, columns) = head
            .split_once(" (")
            .ok_or_else(|| unavailable("the dump has a table without columns"))?;
        let columns = columns.split(", ").map(|name| Column {
            name: name.trim_matches('"').to_owned(),
            kind: Kind::Text,
        });
        let table = Table {
            name: name.trim_matches('"').to_owned(),
            columns: columns.collect(),
        };
        let mut rows = Vec::new();
        loop {
            match lines.next() {
                Some("\\.") => break,
                Some(line) => {
                    let row: Vec<Cell> = line.split('\t').map(field).collect();
                    if row.len() != table.columns.len() {
                        return Err(unavailable("the dump has a row of another length"));
                    }
                    rows.push(row);
                }
                None => return Err(unavailable("the dump ends within a table")),
            }
        }
        found.push(Rows { table, rows });
    }
    Ok(found)
}

/// One field of the text form of `COPY`.
fn field(text: &str) -> Cell {
    if text == "\\N" {
        return Cell::Null;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next() {
            Some('b') => '\u{8}',
            Some('f') => '\u{c}',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('v') => '\u{b}',
            Some(other) => other,
            None => '\\',
        });
    }
    Cell::Text(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_of_a_dump_is_read() {
        let text = "SET x = 1;\n\nCOPY openseat_studio.flow_steps (id_hash, \"values\", used_at) \
                    FROM stdin;\na\\tb\\\\c\t{\"n\":\"\\\\n\"}\t\\N\n\t\\N\t5\n\\.\n\n\
                    COPY openseat_studio.users (id) FROM stdin;\n\\.\n";
        let found = of_copy(text).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].table.name, "flow_steps");
        assert_eq!(found[0].table.columns[1].name, "values");
        assert_eq!(
            found[0].rows,
            [
                vec![
                    Cell::Text("a\tb\\c".into()),
                    Cell::Text("{\"n\":\"\\n\"}".into()),
                    Cell::Null
                ],
                vec![
                    Cell::Text(String::new()),
                    Cell::Null,
                    Cell::Text("5".into())
                ],
            ]
        );
        assert!(found[1].rows.is_empty());
        for bad in [
            "COPY openseat_studio.users (id) FROM stdin;\na",
            "COPY openseat_studio.users (id) FROM stdin;\na\tb\n\\.",
        ] {
            assert!(of_copy(bad).is_err(), "{bad}");
        }
    }
}
