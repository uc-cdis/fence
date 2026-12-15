import flask
from werkzeug.wrappers import Response

from fence.blueprints.login.base import DefaultOAuth2Login, DefaultOAuth2Callback
from fence.config import config
from fence.errors import Forbidden
from fence.resources.openid.cilogon_oauth2 import is_hidden_cilogon_idp

CILOGON_IDP_NAME = "cilogon"


class CilogonLogin(DefaultOAuth2Login):
    """Handle login requests that use CILogon as the identity provider."""

    def __init__(self):
        super(CilogonLogin, self).__init__(
            idp_name=CILOGON_IDP_NAME, client=flask.current_app.cilogon_client
        )

    def get(self) -> Response:
        """
        Start a CILogon login, after rejecting upstream IdPs listed in `HIDE_IDPS`,
        even if the login URL was built by hand instead of picked from the `/login`
        "urls" list.

        Args:
            None. Reads these query parameters from the request:
            - idp (optional): CILogon EntityID of the upstream IdP to log in with,
              forwarded to CILogon as `idphint`
            - redirect (optional): URL to redirect to after login

        Returns:
            Response: redirect to the CILogon authorization endpoint (or the mock
                login response if mock login is enabled)

        Raises:
            Forbidden: if `idp` is listed in `HIDE_IDPS`
        """
        upstream_idp = flask.request.args.get("idp")
        if is_hidden_cilogon_idp(upstream_idp):
            raise Forbidden(
                f"Login through identity provider '{upstream_idp}' is not allowed"
            )
        return super(CilogonLogin, self).get()


class CilogonCallback(DefaultOAuth2Callback):
    def __init__(self):
        # use the configured `user_id_field` if there is one, otherwise default to "sub"
        username_field = (
            config["OPENID_CONNECT"].get(CILOGON_IDP_NAME, {}).get("user_id_field")
            or "sub"
        )
        super(CilogonCallback, self).__init__(
            idp_name=CILOGON_IDP_NAME,
            client=flask.current_app.cilogon_client,
            username_field=username_field,
        )
