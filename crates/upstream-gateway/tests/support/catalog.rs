use tokio_postgres::{Client, Error};

pub async fn snapshot(client: &Client) -> Result<Vec<String>, Error> {
    let rows = client.query(
        "WITH relations AS (
             SELECT oid, relname, relkind, relpersistence FROM pg_class
             WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r','p','f','v','m','S')
         ), objects(definition) AS (
             SELECT jsonb_build_array('relation', relname, relkind, relpersistence,
                        CASE WHEN relkind IN ('v','m') THEN pg_get_viewdef(oid) END)
             FROM relations
             UNION ALL
             SELECT jsonb_build_array('column', r.relname, a.attnum, a.attname,
                        format_type(a.atttypid, a.atttypmod), a.attnotnull,
                        pg_get_expr(d.adbin, d.adrelid), a.attidentity, a.attgenerated)
             FROM relations r JOIN pg_attribute a ON a.attrelid = r.oid
             LEFT JOIN pg_attrdef d ON (d.adrelid, d.adnum) = (a.attrelid, a.attnum)
             WHERE a.attnum > 0 AND NOT a.attisdropped
             UNION ALL
             SELECT jsonb_build_array('constraint', r.relname, c.conname, pg_get_constraintdef(c.oid))
             FROM relations r JOIN pg_constraint c ON c.conrelid = r.oid
             UNION ALL
             SELECT jsonb_build_array('index', r.relname, pg_get_indexdef(i.indexrelid))
             FROM relations r JOIN pg_index i ON i.indrelid = r.oid
             UNION ALL
             SELECT jsonb_build_array('trigger', r.relname, t.tgenabled, pg_get_triggerdef(t.oid))
             FROM relations r JOIN pg_trigger t ON t.tgrelid = r.oid
             UNION ALL
             SELECT jsonb_build_array('function', pg_get_functiondef(p.oid))
             FROM pg_proc p WHERE p.pronamespace = current_schema()::regnamespace AND p.prokind <> 'a'
         )
         SELECT definition::text FROM objects ORDER BY definition",
        &[],
    ).await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}
