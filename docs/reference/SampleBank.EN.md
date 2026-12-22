# Sample Bank | Service certificates in digital banking

[简体中文](SampleBank.ZH-CN.md)

This teaching note uses illustrative fields. It is separate from the 32 runnable institutions.

A fictional bank needs to establish who looks after a certificate used by its digital banking service. Staff compare the system register, certificate delivery list and service observations from the same round.

## Who can account for a certificate?

| Role | Material | What to look for |
|---|---|---|
| Digital channels team | System register | Registered service and owner |
| Certificate delivery team | Delivery list | Certificate ID supplied to the channel |
| Service operations team | Observation for the current round | Time, service and certificate presented |

**Digital channel → banking service** shows the direction of a business request in this example. It makes no assumption about hosts or network layout.

## Follow one delivery

The register names the recorded owner. The delivery list identifies the certificate supplied. Check what the service presented during the round and leave any gaps open.

For example, the register identifies a service by `service_id`, the delivery list has a `certificate_id` and the observation records `observed_at`. Join the records by service, then compare the certificate ID and time. If you have only the delivery list, record delivery and leave runtime status unknown.

## Using this reference

This fictional teaching example uses illustrative fields. There is no bank environment to start here. For a hands-on exercise, select an institution from the [overview](../../README.md) and follow its guide to the files and run instructions.
