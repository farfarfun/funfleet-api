use super::*;

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Operation {
    Read {
        read_revision: i64,
        expected_version: i64,
    },
    Unread {
        expected_version: i64,
    },
}

pub(super) async fn acknowledge(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(op): Json<Operation>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let (head, read, manual, version): (i64, i64, bool, i64) = tx
        .query_row(
            "SELECT head,read_rev,manual,read_version FROM sessions WHERE id=?1 AND thread=id",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let (expected, revision) = match op {
        Operation::Read {
            expected_version,
            read_revision,
        } => (expected_version, Some(read_revision)),
        Operation::Unread { expected_version } => (expected_version, None),
    };
    if !(0..=9007199254740991).contains(&expected)
        || revision.is_some_and(|v| !(0..=head).contains(&v))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let conflict = revision.is_none() && expected != version;
    let next = read.max(revision.unwrap_or(read));
    let flag = if expected == version {
        revision.is_none()
    } else {
        manual
    };
    let changed = next != read || flag != manual;
    if changed {
        tx.execute(
            "UPDATE sessions SET read_rev=?2,manual=?3,read_version=read_version+1 WHERE id=?1",
            params![id, next, flag],
        )
        .map_err(|_| INTERNAL)?;
    }
    tx.commit().map_err(|_| INTERNAL)?;
    if changed {
        hub.notify();
    }
    Ok((
        if conflict {
            StatusCode::CONFLICT
        } else {
            StatusCode::OK
        },
        Json(json!({
            "status":if conflict {"conflict"}else{"ok"},"contentRevision":head,
            "readState":{"readRevision":next,"manualUnread":flag,"version":version+i64::from(changed)}
        })),
    ))
}
