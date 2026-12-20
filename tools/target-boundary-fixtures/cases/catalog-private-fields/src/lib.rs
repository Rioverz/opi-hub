use opi_target_catalog::OfflineCatalog;

pub fn alternate() -> OfflineCatalog {
    OfflineCatalog {
        registry: todo!(),
        layers: Default::default(),
        skipped: Vec::new(),
    }
}
