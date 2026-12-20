"""The opi-hub proof registry and its typed runners

registry.py classifies every assertion and the type modules (static, mock,
`mutation`, `hil`, `soak`) execute what a selection needs once and hand the
raw results to evaluators.py, which decides each assertion on its own rule
"""
