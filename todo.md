# TODOs

* Currently working on:

  Proposal impls & tests

## IKE\_SA\_INIT on UDP 500

### IKE\_SA\_INIT Request on UDP 500

#### Header
[x] Build impls [header](./src/model/payloads/header/mod.rs) payload
[x] Build tests for [header](./src/model/payloads/header/mod.rs) payload

#### Security Association
[x] Build impls [security association](./src/model/payloads/security_association/) payload.
   * [x] Security Association
   * [x] IkeV2PayloadType
   * [x] Proposal
     - [X] Last Substruc
     - [X] IkeV2SecurityProtocolIdentifier
     - [X] Transform
       + [X] LastSubstruc
       + [X] TransformTypeValues
         * [X] EncryptionAlgorithmTransformId
         * [X] PseudoRandomFunctionTransformId
         * [X] IntegrityAlgorithmTransformId
         * [X] KeyExchangeMethodTransformId
         * [X] ExtendedSequenceNumbersTransformId
         * [X] TransportAttributeType
[x] Build tests for [security association](./src/model/payloads/security_association.rs) payload.
   * [x] Security Association
   * [x] IkeV2PayloadType
   * [x] Proposal
     - [X] Last Substruc
     - [X] IkeV2SecurityProtocolIdentifier
     - [X] Transform
       + [X] LastSubstruc
       + [X] TransformTypeValues
         * [X] EncryptionAlgorithmTransformId
         * [X] PseudoRandomFunctionTransformId
         * [X] IntegrityAlgorithmTransformId
         * [X] KeyExchangeMethodTransformId
         * [X] ExtendedSequenceNumbersTransformId
         * [X] TransportAttributeType
[] Build impls [key exchange](./src/model/payloads/key_exchange.rs) payload.
[] Build tests for [key exchange](./src/model/payloads/key_exchange.rs) payload.
[] Build impls [nonce](./src/model/payloads/nonce.rs) payload.
[] Build tests for [nonce](./src/model/payloads/nonce.rs) payload.
[] Build `IKE_SA_INIT` request messages and tests

### IKE\_SA\_INIT response on UDP 500
[] Build impls [certreq](./src/model/payloads/certreq.rs) payload.
[] Build tests for [certreq](./src/model/payloads/certreq.rs) payload.
[] Build `IKE_SA_INIT` response messages and tests

## IKE\_SA\_AUTH messages and tests
[] Build `IKE_AUTH` messages and tests

## CREATE\_CHILD\_SA messages and tests
[] Build `CREATE_CHILD_SA` messages and tests

## INFORMATIONAL messages and tests
[] Build `INFORMATIONAL` messages and tests

## Testrun
[] Testrun with strongSwan
