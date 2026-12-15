import os
from yaml import safe_load as yaml_load
import urllib.parse

import gen3cirrus
from os.path import expanduser
from gen3config import Config

from cdislogging import get_logger

logger = get_logger(__name__)

DEFAULT_CFG_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "config-default.yaml"
)

# Folders to look in for the *config.yaml for fence
CONFIG_SEARCH_FOLDERS = ["/var/www/fence", "{}/.gen3/fence".format(expanduser("~"))]


class FenceConfig(Config):
    def post_process(self):
        # backwards compatibility if no new YAML cfg provided
        # these cfg use to be in settings.py so we need to make sure they gets defaulted
        with open(DEFAULT_CFG_PATH) as f:
            default_config = yaml_load(f)

        defaults = [
            "APPLICATION_ROOT",
            "AUTHLIB_INSECURE_TRANSPORT",
            "SESSION_COOKIE_SECURE",
            "ACCESS_TOKEN_COOKIE_NAME",
            "SESSION_COOKIE_NAME",
            "OAUTH2_TOKEN_EXPIRES_IN",
            "ACCESS_TOKEN_EXPIRES_IN",
            "REFRESH_TOKEN_EXPIRES_IN",
            "SESSION_TIMEOUT",
            "SESSION_LIFETIME",
            "RENEW_ACCESS_TOKEN_BEFORE_EXPIRATION",
            "ACCESS_TOKEN_RENEWAL_THRESHOLD",
            "GOOGLE_SERVICE_ACCOUNT_KEY_FOR_URL_SIGNING_EXPIRES_IN",
            "GOOGLE_USER_SERVICE_ACCOUNT_ACCESS_EXPIRES_IN",
            "GOOGLE_ACCOUNT_ACCESS_EXPIRES_IN",
            "dbGaP",
            "CIRRUS_CFG",
            "WHITE_LISTED_GOOGLE_PARENT_ORGS",
            "CLIENT_CREDENTIALS_ON_DOWNLOAD_ENABLED",
            "DATA_UPLOAD_BUCKET",
            "DEFAULT_BACKOFF_SETTINGS_MAX_TRIES",
            "ARBORIST_TIMEOUT",
            "HIDE_IDPS",
            "GEN3_EMBEDDINGS_API_REGEX",
            "MAX_BULK_CONTENT_GUIDS_COUNT",
            "DPOP_ENABLED",
            "DPOP_NONCE_TTL",
        ]
        for default in defaults:
            self.force_default_if_none(default, default_cfg=default_config)

        # allow setting DB connection string via env var
        if os.environ.get("DB"):
            logger.info(
                "Found environment variable 'DB': overriding 'DB' field from config file"
            )
            self["DB"] = os.environ["DB"]
        else:
            logger.info(
                "Environment variable 'DB' empty or not set: using 'DB' field from config file"
            )

        # allow setting INDEXD_PASSWORD via env var
        if os.environ.get("INDEXD_PASSWORD"):
            logger.info(
                "Found environment variable 'INDEXD_PASSWORD': overriding 'INDEXD_PASSWORD' field from config file"
            )
            self["INDEXD_PASSWORD"] = os.environ["INDEXD_PASSWORD"]
        else:
            logger.debug(
                "Environment variable 'INDEXD_PASSWORD' empty or not set: using 'INDEXD_PASSWORD' field from config file"
            )

        self._validate_task_token_ttls()

        if self._configs.get("DPOP_ENABLED"):
            logger.info("DPoP is enabled.")

            # allow setting DPOP_SHARED_SECRET via env var
            if os.environ.get("DPOP_SHARED_SECRET"):
                logger.info(
                    "Found environment variable 'DPOP_SHARED_SECRET': overriding 'DPOP_SHARED_SECRET' field from config file"
                )
                self["DPOP_SHARED_SECRET"] = os.environ["DPOP_SHARED_SECRET"]
            else:
                logger.info(
                    "Environment variable 'DPOP_SHARED_SECRET' empty or not set: using 'DPOP_SHARED_SECRET' field from config file"
                )

            # Only the web app signs or verifies nonces, so a missing secret is enforced in
            # `fence.app_config` rather than here; CLI and job processes load config without it.
            if not self["DPOP_SHARED_SECRET"]:
                logger.warning(
                    "DPOP_ENABLED is set but DPOP_SHARED_SECRET field empty or not set. "
                    "This is fine for CLI/job processes but the web app will refuse to start."
                )

            # allow setting DPOP_NONCE_TTL via env var
            if os.environ.get("DPOP_NONCE_TTL"):
                logger.info(
                    "Found environment variable 'DPOP_NONCE_TTL': overriding 'DPOP_NONCE_TTL' field from config file"
                )
                self["DPOP_NONCE_TTL"] = os.environ["DPOP_NONCE_TTL"]
            else:
                logger.info(
                    "Environment variable 'DPOP_NONCE_TTL' empty or not set: using 'DPOP_NONCE_TTL' field from config file"
                )

            try:
                nonce_ttl = int(self["DPOP_NONCE_TTL"])
            except (TypeError, ValueError):
                raise Exception(
                    "DPOP_NONCE_TTL must be a whole number of seconds, got: {}".format(
                        self["DPOP_NONCE_TTL"]
                    )
                )
            if nonce_ttl <= 0:
                raise Exception(
                    "DPOP_NONCE_TTL must be greater than 0, got: {}".format(nonce_ttl)
                )

            # authutils reads this from the environment every time it mints or verifies a
            # nonce, so exporting it is what makes the config value take effect at all.
            # Parsing it here turns a bad value into a boot failure rather than a 500 on
            # the first token request.
            self["DPOP_NONCE_TTL"] = nonce_ttl
            os.environ["DPOP_NONCE_TTL"] = str(nonce_ttl)

        if "ROOT_URL" not in self._configs and "BASE_URL" in self._configs:
            url = urllib.parse.urlparse(self._configs["BASE_URL"])
            self._configs["ROOT_URL"] = "{}://{}".format(url.scheme, url.netloc)

        # allow authlib traffic on http for development if enabled. By default
        # it requires https.
        #
        # NOTE: use when fence will be deployed in such a way that fence will
        #       only receive traffic from internal clients, and can safely use HTTP
        if (
            self._configs.get("AUTHLIB_INSECURE_TRANSPORT")
            and "AUTHLIB_INSECURE_TRANSPORT" not in os.environ
        ):
            os.environ["AUTHLIB_INSECURE_TRANSPORT"] = "true"

        # if we're mocking storage, ignore the storage backends provided
        # since they'll cause errors if misconfigured
        if self._configs.get("MOCK_STORAGE", False):
            self._configs["STORAGE_CREDENTIALS"] = {}

        gen3cirrus.config.config.update(**self._configs.get("CIRRUS_CFG", {}))

        # if we have a default google project for billing requester pays, we should
        # NOT allow end-users to have permission to create Temporary Google Service
        # Account credentials, as they could use the default project to bill non-Fence
        # aware Google Buckets
        #
        # NOTE: This does NOT restrict clients from generating temporary service account
        #       credentials under the assumption that the clients are trusted 1) not
        #       to share the credentials directly with end-users and 2) will not mis-use
        #       billing rights (in other words, only use it when interacting with buckets
        #       Fence is aware of)
        if self._configs.get("BILLING_PROJECT_FOR_SA_CREDS") or self._configs.get(
            "BILLING_PROJECT_FOR_SIGNED_URLS"
        ):
            if (
                "USER_ALLOWED_SCOPES" in self._configs
                and "google_credentials" in self._configs["USER_ALLOWED_SCOPES"]
            ):
                logger.warning(
                    "Configuration does not restrict end-user access to billing. Correcting. "
                    "BILLING_PROJECT_FOR_SA_CREDS or BILLING_PROJECT_FOR_SIGNED_URLS is set to a non-None value. "
                    "USER_ALLOWED_SCOPES includes `google_credentials`. Removing "
                    "`google_credentials` from USER_ALLOWED_SCOPES as this could allow "
                    "end-users to indescriminently bill our default project. Clients are inheritently "
                    "trusted, so we do not restrict this scope for clients."
                )
                self._configs["USER_ALLOWED_SCOPES"].remove("google_credentials")

            if (
                "SESSION_ALLOWED_SCOPES" in self._configs
                and "google_credentials" in self._configs["SESSION_ALLOWED_SCOPES"]
            ):
                logger.warning(
                    "Configuration does not restrict end-user access to billing. Correcting. "
                    "BILLING_PROJECT_FOR_SA_CREDS or BILLING_PROJECT_FOR_SIGNED_URLS is set to a non-None value. "
                    "SESSION_ALLOWED_SCOPES includes `google_credentials`. Removing "
                    "`google_credentials` from USER_ALLOWED_SCOPES as this could allow "
                    "end-users to indiscriminately bill our default project. Clients are inherently "
                    "trusted, so we do not restrict this scope for clients."
                )
                self._configs["SESSION_ALLOWED_SCOPES"].remove("google_credentials")

        if (
            not self._configs["ENABLE_VISA_UPDATE_CRON"]
            and self._configs["GLOBAL_PARSE_VISAS_ON_LOGIN"] is not False
        ):
            raise Exception(
                "Visa parsing on login is enabled but `ENABLE_VISA_UPDATE_CRON` is disabled!"
            )

        if not isinstance(self._configs["RAS_PREFER_ERA_IDENTITY"], bool):
            raise TypeError(
                "Expected 'RAS_PREFER_ERA_IDENTITY' configuration to be a boolean."
            )
        if (
            self._configs["RAS_PREFER_ERA_IDENTITY"]
            and not self._configs["GLOBAL_PARSE_VISAS_ON_LOGIN"]
        ):
            logger.warning(
                "RAS_PREFER_ERA_IDENTITY is enabled, but GLOBAL_PARSE_VISAS_ON_LOGIN is "
                "disabled. RAS-authenticated users will be resolved as their eRA identity "
                "when possible, but download permissions will be delayed until the next "
                "update-visas cronjob execution."
            )
            if not self._configs["ENABLE_VISA_UPDATE_CRON"]:
                logger.warning(
                    "However, ENABLE_VISA_UPDATE_CRON is also disabled, so eRA users will "
                    "never receive download permissions."
                )

        for idp_id, idp in self._configs.get("OPENID_CONNECT", {}).items():
            if not isinstance(idp, dict):
                raise TypeError(
                    "Expected 'OPENID_CONNECT' configuration to be a dictionary."
                )
            mfa_info = idp.get("multifactor_auth_claim_info")
            if mfa_info and mfa_info["claim"] not in ["amr", "acr"]:
                logger.warning(
                    f"IdP '{idp_id}' is using multifactor_auth_claim_info '{mfa_info['claim']}', which is neither AMR or ACR. Unable to determine if a user used MFA. Fence will continue and assume they have not used MFA."
                )

            groups_sync_enabled = idp.get("is_authz_groups_sync_enabled", False)
            # when is_authz_groups_sync_enabled, then you must provide authz_groups_sync, with group prefix
            if groups_sync_enabled:
                if not idp.get("authz_groups_sync"):
                    error = f"Error: is_authz_groups_sync_enabled is enabled, required values not configured, for idp: {idp_id}"
                    logger.error(error)
                    raise Exception(error)
                if not self._configs.get("ARBORIST"):
                    error = f"Error: is_authz_groups_sync_enabled is enabled for idp '{idp_id}' but ARBORIST url is not configured"
                    logger.error(error)
                    raise Exception(error)

            if (
                idp_id == "ras"
                and self._configs["RAS_PREFER_ERA_IDENTITY"]
                and "federated_identities_ial2" not in idp.get("scope").split(" ")
            ):
                logger.warning(
                    "eRA identity favoritism is enabled, but the current `OPENID_CONNECT` "
                    "configuration for RAS does not request any eRA identity information. To "
                    "fully enable eRA identity favoritism, append `federated_identities_ial2` "
                    "to `OPENID_CONNECT.ras.scope`."
                )

        self._validate_parent_child_studies(self._configs["dbGaP"])

    def get_task_token_default_ttl(self, task_token_type: str) -> int:
        """
        Get the default lifetime (in seconds) of a task token type.
        The default is set in `DEFAULT_TASK_TOKEN_TTL` and falls back to
        `MAX_ACCESS_TOKEN_TTL`.
        """
        default_ttls = self._configs.get("DEFAULT_TASK_TOKEN_TTL") or {}
        fallback_default_ttl = self._configs.get("MAX_ACCESS_TOKEN_TTL", 3600)
        return default_ttls.get(task_token_type, fallback_default_ttl)

    def _validate_task_token_ttls(self):
        """
        `MAX_TASK_TOKEN_TTL[type]` cannot be lower than the default TTL of that task
        token type (`DEFAULT_TASK_TOKEN_TTL[type]`, which falls back to `MAX_ACCESS_TOKEN_TTL`).
        """
        max_ttls = self._configs.get("MAX_TASK_TOKEN_TTL") or {}
        for task_token_type, max_ttl in max_ttls.items():
            default_ttl = self.get_task_token_default_ttl(task_token_type)
            if max_ttl < default_ttl:
                raise Exception(
                    "MAX_TASK_TOKEN_TTL for task token type '{}' ({}) cannot be lower than its default TTL ({})".format(
                        task_token_type, max_ttl, default_ttl
                    )
                )

    @staticmethod
    def _validate_parent_child_studies(dbgap_configs):
        if isinstance(dbgap_configs, list):
            configs = dbgap_configs
        else:
            configs = [dbgap_configs]

        all_parent_studies = set()
        for dbgap_config in configs:
            study_mapping = dbgap_config.get("parent_to_child_studies_mapping", {})
            parent_studies = study_mapping.keys()
            conflicts = parent_studies & all_parent_studies
            if len(conflicts) > 0:
                raise Exception(
                    f"{conflicts} are duplicate parent study ids found in parent_to_child_studies_mapping for "
                    f"multiple dbGaP configurations."
                )
            all_parent_studies.update(parent_studies)


config = FenceConfig(DEFAULT_CFG_PATH)
