# Provian for Python

Read the current PVT deployment and individual PVT balances on Base through two independent RPC operators. This client verifies the pinned Pointer V2 runtime, its manifest, component code and wiring before returning a result. It accepts no signing key and sends no transactions.

Install with `python -m pip install provian-sdk`. Python 3.10 or later is required.

```python
from provian import Provider, current_deployment, balance_of

# Each callable takes a JSON-RPC method and parameter list. Return the raw
# JSON-RPC result, raising an exception on any RPC or transport error.
a = Provider("operator-a", first_rpc)
b = Provider("operator-b", second_rpc)
deployment = current_deployment(a, b)
print(deployment.addresses["kernel"], deployment.block)
atomic_pvt = balance_of(a, b, wallet_address)
```

Supply clients for independently operated Base providers that support canonical block-hash reads. Two aliases for one service do not give independent evidence. Your application owns its RPC transports and credentials. Use trusted HTTPS endpoints and refuse redirects. Each call verifies a fresh block. One PVT contains 10¹⁸ atomic units. A failed verification raises an exception. Never treat an error as a zero balance or fall back to an old kernel.

Version 1.0 is a new read-only API. It does not restore the retired Python device recorder, meter or profile client. For witnessed work, use the Provian observer and the agent SDK. Keep existing device records with their owner.
