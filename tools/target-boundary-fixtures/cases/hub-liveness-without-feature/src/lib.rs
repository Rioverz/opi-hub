pub fn alternate(server: opi_hub::HubServer, liveness: opi_hub::Liveness) -> opi_hub::HubServer {
    server.liveness(liveness)
}
