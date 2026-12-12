use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            table.string("authenticatable_id").index();
            table.text("name");
            table.string("credential_id").unique();
            table.json("data");
            table.timestamp("last_used_at").nullable();
            table.timestamp("created_at");
            table.timestamp("updated_at");
        })
        .await
}
