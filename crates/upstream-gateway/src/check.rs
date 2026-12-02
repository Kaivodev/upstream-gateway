use crate::{Mode, Role, admin::package::Packages, api::PluginPackage, config::Config};
use anyhow::Result;
use deadpool_postgres::Pool;
use futures_util::TryStreamExt;
use plugin_host::package::hex;
use plugin_package::Enabled;
use prost::Message;
use std::path::Path;

pub async fn check(path: &Path) -> Result<Vec<String>> {
    let (config, mode) = Config::read(path)?;
    rejections(
        &config.startup.pool(mode)?,
        config.role,
        mode,
        &config.runtime.enabled,
    )
    .await
}

pub(crate) async fn rejections(
    pool: &Pool,
    role: Role,
    mode: Mode,
    enabled: &Enabled,
) -> Result<Vec<String>> {
    let mut client = pool.get().await?;
    let tx = client.build_transaction().read_only(true).start().await?;
    let mut enabled = enabled.clone();
    crate::schema::restrict_state(&*tx, role, &mut enabled).await?;
    let mut rejected = Vec::new();
    {
        let rows = tx
            .query_raw(
                // The same rows as startup: a trade instance keeps revoked packages to finish
                // existing orders, so narrowing its list can make them unavailable too.
                "SELECT digest, code, version, material FROM packages p WHERE ready AND (NOT EXISTS
            (SELECT 1 FROM revocations r WHERE r.digest=p.digest) OR $1) ORDER BY digest",
                [role == Role::Trade],
            )
            .await?;
        tokio::pin!(rows);
        while let Some(row) = rows.try_next().await? {
            let wire = PluginPackage::decode(row.try_get::<_, &[u8]>(3)?);
            let manifest = wire
                .as_ref()
                .map(|v| v.manifest_json.as_slice())
                .unwrap_or_default();
            let generation = plugin_package::generation(manifest).ok();
            if let Err(status) =
                Packages::admit(generation.unwrap_or(0), manifest, role, mode, &enabled)
            {
                let generation = generation.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
                let reason = status.message();
                let digest = hex(row.try_get(0)?);
                let code: &str = row.try_get(1)?;
                let version: &str = row.try_get(2)?;
                rejected.push(format!("{digest} {code} {version} {generation} {reason}"));
            }
        }
    }
    tx.commit().await?;
    Ok(rejected)
}
