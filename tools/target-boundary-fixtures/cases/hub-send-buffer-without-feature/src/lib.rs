pub fn alternate(server: opi_hub::HubServer) -> opi_hub::HubServer {
    server.send_buffer(1)
}
