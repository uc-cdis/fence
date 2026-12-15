## eRA Identity Favoritism

This is an optional feature. When RAS reports that the signed-in user has a linked eRA Commons account, Fence will resolve the user as their eRA Commons identity instead of their primary identity during login, during the passport permission sync, and during the periodic permission refresh. This feature is a compatibility tool for integrating with environments that primarily identify users by their eRA identity. Because dbGaP permissions are granted to eRA identities, keying users by their eRA ID causes Arborist to include dbGaP permissions in the user's AuthZ permission set.

To enable this feature, first set the `RAS_PREFER_ERA_IDENTITY` configuration to true. To fully enable the feature, some related configurations must also be set.
1. `OPENID_CONNECT.ras.scope` must include `federated_identities_ial2`. Without this, RAS will not return any eRA identity information.
1. `GLOBAL_PARSE_VISAS_ON_LOGIN` must be true.
1. `ENABLE_VISA_UPDATE_CRON` must be true.
