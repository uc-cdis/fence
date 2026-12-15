from typing import Optional

import flask

from fence.config import config
from fence.errors import Forbidden
from .idp_oauth2 import Oauth2ClientBase


def is_hidden_cilogon_idp(upstream_idp: Optional[str]) -> bool:
    """
    Check whether a CILogon upstream IdP is listed in the `HIDE_IDPS` config and
    must not be allowed to log in.

    Args:
        upstream_idp (Optional[str]): CILogon EntityID of the upstream IdP (a SAML
            entityID or an OIDC issuer).
            None or "" if no upstream IdP was specified.

    Returns:
        bool: True if `upstream_idp` is set and listed in `HIDE_IDPS`, False otherwise
    """
    return bool(upstream_idp) and upstream_idp in (config.get("HIDE_IDPS") or [])


class CilogonOauth2Client(Oauth2ClientBase):
    """
    client for interacting with CILogon OIDC
    """

    DISCOVERY_URL = "https://cilogon.org/.well-known/openid-configuration"

    def __init__(self, settings, logger, HTTP_PROXY=None):
        super(CilogonOauth2Client, self).__init__(
            settings,
            logger,
            scope=settings.get("scope") or "openid email profile",
            idp="CILogon",
            HTTP_PROXY=HTTP_PROXY,
        )

    def get_auth_url(self):
        """
        Get authorization uri from discovery doc.

        If the login request includes an `idp` query parameter (an upstream IdP
        EntityID, as returned in the `/login` "urls" when CILogon IdP discovery is
        configured), forward it to CILogon as `idphint` so the user is sent straight
        to that IdP.
        """
        authorization_endpoint = self.get_value_from_discovery_doc(
            "authorization_endpoint", "https://cilogon.org/authorize"
        )

        # Not stored in the session: the user can log in with a different IdP than
        # the hinted one, so the IdP logged in audit logs and metrics is only taken
        # from the `idp` claim in `get_auth_info`
        extra_params = {}
        upstream_idp = flask.request.args.get("idp")
        if upstream_idp:
            extra_params["idphint"] = upstream_idp

        uri, _ = self.session.create_authorization_url(
            authorization_endpoint, prompt="login", **extra_params
        )

        return uri

    def get_auth_info(self, code):
        # use the configured `user_id_field` if there is one, otherwise default to "sub"
        user_id_field = self.settings.get("user_id_field") or "sub"

        try:
            token_endpoint = self.get_value_from_discovery_doc(
                "token_endpoint", "https://cilogon.org/oauth2/token"
            )
            jwks_endpoint = self.get_value_from_discovery_doc(
                "jwks_uri", "https://cilogon.org/oauth2/certs"
            )
            claims, refresh_token, access_token = self.get_jwt_claims_identity(
                token_endpoint, jwks_endpoint, code
            )
        except Exception as e:
            self.logger.exception("Can't get user info")
            return {"error": "Can't get your CILogon {}: {}".format(user_id_field, e)}

        # The `idp` claim is the EntityID of the IdP the user actually authenticated
        # with. CILogon only returns it when the `org.cilogon.userinfo` scope is
        # requested. Check it here because the user may have picked a different IdP
        # on the CILogon page than the one hinted with `idphint`.
        #
        # The IdP is stored as `upstream_idp`, which audit logs and login metrics record
        # (audit-service registers `upstream_idp` as `fence_idp`, so the audit fields
        # are: idp=cilogon, fence_idp=<EntityID>, shib_idp=None).
        # Values left in the session by an earlier login are cleared first, so they are
        # not recorded for this login.
        flask.session.pop("upstream_idp", None)
        flask.session.pop("shib_idp", None)
        upstream_idp = claims.get("idp")
        if upstream_idp:
            flask.session["upstream_idp"] = upstream_idp
            if is_hidden_cilogon_idp(upstream_idp):
                raise Forbidden(
                    f"Login through identity provider '{upstream_idp}' is not allowed"
                )
        elif config.get("HIDE_IDPS"):
            self.logger.warning(
                "HIDE_IDPS is configured but the CILogon 'idp' claim is missing, so "
                "the upstream IdP cannot be checked. Add 'org.cilogon.userinfo' to "
                "'OPENID_CONNECT.cilogon.scope' to enforce HIDE_IDPS at login."
            )

        if claims.get(user_id_field):
            return {
                user_id_field: claims[user_id_field],
                "sub": claims.get("sub"),
            }
        else:
            return {"error": "Can't get user's CILogon {}".format(user_id_field)}
