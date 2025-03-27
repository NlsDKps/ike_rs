# Exchanges and Payloads

This document describes IKE exchanges and payloads supported by this crate.

## IKE\_SA\_INIT Exchange

The `IKE_SA_INIT` exchange is used to ... .

The initiator sends a request to the responder containing ... .

```text
request             --> [N(COOKIE),]
                        SA, KE, Ni,
                        [N(NAT_DETECTION_SOURCE_IP)+,
                        N(NAT_DETECTION_DESTINATION_IP),]
                        [V+][N+]
```

The responder sends one of the following responses based on ... .

```text
normal response     <-- SA, KE, Nr,
(no cookie)             [N(NAT_DETECTION_SOURCE_IP),
                        N(NAT_DETECTION_DESTINATION_IP),]
                        [[N(HTTP_CERT_LOOKUP_SUPPORTED),] CERTREQ+,]
                        [V+][N+]
```

