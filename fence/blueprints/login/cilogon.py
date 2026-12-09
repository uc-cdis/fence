import flask

from fence.blueprints.login.base import DefaultOAuth2Login, DefaultOAuth2Callback
from fence.config import config
from fence.errors import Forbidden
from fence.resources.openid.cilogon_oauth2 import is_hidden_cilogon_idp

CILOGON_IDP_NAME = "cilogon"


class CilogonLogin(DefaultOAuth2Login):
    def __init__(self):
        super(CilogonLogin, self).__init__(
            idp_name=CILOGON_IDP_NAME, client=flask.current_app.cilogon_client
        )

    def get(self):
        # Reject upstream IdPs listed in HIDE_IDPS, even if the login URL was
        # built by hand instead of picked from the `/login` "urls" list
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
