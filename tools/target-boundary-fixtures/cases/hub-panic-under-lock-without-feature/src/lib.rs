pub fn alternate(state: &opi_hub::RpcState) {
    state.panic_under_lock();
}
