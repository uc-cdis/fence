## eRA Identity Favoritism

This is an optional feature. When RAS reports that the signed-in user has a linked eRA Commons
account, Fence will resolve the user as their eRA Commons identity instead of their primary
identity during login, during the passport permission sync, and during the periodic permission
refresh. This feature is a compatibility tool for integrating with environments that primarily
identify users by their eRA identity. Because dbGaP permissions are granted to eRA identities,
keying users by their eRA ID causes Arborist to include dbGaP permissions in the user's AuthZ
permission set.

To enable this feature, set the `RAS_PREFER_ERA_IDENTITY` configuration to true.

To fully enable the feature, some related configurations must also be set.
1. `OPENID_CONNECT.ras.scope` must include `federated_identities_ial2`. Without this, RAS will\
   not return any eRA identity information and this feature will never be exercised.
1. `GLOBAL_PARSE_VISAS_ON_LOGIN` must be True. This feature is required to apply visa-based\
   permissions on login. Without this, download permission grants will be delayed until the\
   next update-visas cronjob execution.
1. `ENABLE_VISA_UPDATE_CRON` must be True. Fence will not start if this is False and\
   `GLOBAL_PARSE_VISAS_ON_LOGIN` is True. In the case where both are False, download\
   permissions will never be granted to eRA users.
