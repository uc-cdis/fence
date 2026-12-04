import json

import flask
from flask_restful import Resource

from fence.auth import require_auth_header, current_token
from fence.authz.auth import (
    authorize as authz_authorize,
    can_user_get_task_token,
    get_task_token_ttls,
)
from fence.errors import Forbidden, UserError
from fence.jwt.blacklist import blacklist_token
from fence.jwt.dpop import jti_seen
from fence.models import UserRefreshToken
from fence.config import config
from authutils.dpop import validate_dpop_proof
from authutils.errors import InvalidNonceErrorAuthorizationServer

from fence.resources.storage.cdis_jwt import (
    create_api_key,
    create_user_access_token,
    validate_api_key,
)

from cdislogging import get_logger

logger = get_logger(__name__)


class ApiKeyList(Resource):
    """
    For ``/credentials/api`` endpoint.
    """

    @require_auth_header({"credentials"})
    def get(self):
        """
        List access keys for user

        **Example:**
        .. code-block:: http

               POST /credentials/apis/ HTTP/1.1
               Content-Type: application/json
               Accept: application/json

        .. code-block:: JavaScript

            {
                "jtis":
                [
                   {"jti": "e9d58890-99b0-44f0-88bd-3ebc370b1329", "exp": 12345678},
                   {"jti": "e9d58890-99b0-44f0-88bd-3ebc370b132a", "exp": 17245678}
                ]
            }
        """
        user_id = current_token["sub"]

        with flask.current_app.db.session as session:
            tokens = (
                session.query(UserRefreshToken)
                .filter_by(userid=user_id)
                .order_by(UserRefreshToken.expires.desc())
                .all()
            )
            result = {
                "jtis": [{"jti": item.jti, "exp": item.expires} for item in tokens]
            }

        return flask.jsonify(result)

    @require_auth_header({"credentials"})
    def post(self):
        """
        Generate a key for user

        **Example:**
        .. code-block:: http

               POST /credentials/api/?expires_in=3600 HTTP/1.1
               Content-Type: application/json
               Accept: application/json

        .. code-block:: JavaScript

            {
                "key_id": result,
                "api_key": result
            }
        """
        client_id = current_token.get("azp") or None
        user_id = current_token["sub"]

        # fence identifies access_token endpoint, openid is the default
        # scope for service endpoints
        default_scope = ["fence", "openid"]
        content_type = flask.request.headers.get("Content-Type")
        if content_type == "application/x-www-form-urlencoded":
            scope = flask.request.form.getlist("scope")
        else:
            try:
                scope = (json.loads(flask.request.data).get("scope")) or []
            except ValueError:
                scope = []
        if not isinstance(scope, list):
            scope = scope.split(",")
        scope.extend(default_scope)
        for s in scope:
            if s not in config["USER_ALLOWED_SCOPES"]:
                flask.abort(400, "Scope {} is not supported".format(s))

        # add all scopes from the user's access token;
        # remove any scopes that have been removed from USER_ALLOWED_SCOPES
        scope.extend(
            [s for s in current_token["scope"] if s in config["USER_ALLOWED_SCOPES"]]
        )

        # a token created using an API key cannot be used to create a new API key
        scope = [s for s in set(scope) if s != "credentials"]

        max_ttl = config.get("MAX_API_KEY_TTL", 2592000)
        expires_in = min(int(flask.request.args.get("expires_in", max_ttl)), max_ttl)
        api_key, claims = create_api_key(
            user_id, flask.current_app.keypairs[0], expires_in, scope, client_id
        )
        return flask.jsonify(dict(key_id=claims["jti"], api_key=api_key))


class ApiKey(Resource):
    @require_auth_header({"credentials"})
    def delete(self, access_key):
        """
        Delete a key for user, or for any user if the caller is an admin

        :param access_key: existing access key that belongs to this user, or to
            any user if the caller is an admin

        :statuscode 204 Success
        :statuscode 404 Access key doesn't exist, or the caller is neither its
            owner nor an admin
        """
        user_id = current_token["sub"]

        jti = access_key
        with flask.current_app.db.session as session:
            api_key = session.query(UserRefreshToken).filter_by(jti=jti).first()
        not_found_msg = "token not found with JTI {}".format(jti)
        if not api_key:
            flask.abort(404, not_found_msg)

        # Check if the admin can delete the token.
        if str(api_key.userid) != user_id:
            try:
                authz_authorize(
                    "/services/fence/admin",
                    "delete",
                    user_id=current_token["context"]["user"]["name"],
                )
            except Forbidden:
                flask.abort(404, not_found_msg)

        blacklist_token(jti, api_key.expires)

        return "", 204


class AccessKey(Resource):
    def post(self):
        """
        Generate an access_token for user given api_key

        :query expires_in: expiration time in seconds, default to 3600, max is 3600

        **Example:**
        .. code-block:: http

               POST /credentials/api/access_token HTTP/1.1
               Content-Type: application/json
               Accept: application/json


        .. code-block:: JavaScript

            {
                "access_token": "token_value"
            }
        """
        if (
            flask.request.headers.get("Content-Type")
            == "application/x-www-form-urlencoded"
        ):
            api_key = flask.request.form.get("api_key")
        else:
            try:
                api_key = json.loads(flask.request.data).get("api_key")
            except ValueError:
                api_key = None
        if not api_key:
            flask.abort(400, "Please provide an api_key in payload")

        # TODO Instead of using this endpoint for task tokens, implement oauth2 token exchange
        # (https://datatracker.ietf.org/doc/html/rfc8693): exchange a Refresh Token or API Key for
        # a longer-lived, downscoped access token. authlib doesn't support token exchange yet
        # (https://github.com/authlib/authlib/issues/821).
        # => https://ctds-planx.atlassian.net/browse/PD-190
        task_token_type = flask.request.args.get("task_token") or None
        if (
            task_token_type
            and task_token_type not in config["ALLOWED_TASK_TOKEN_TYPES"]
        ):
            raise UserError(
                f"Invalid 'task_token' value '{task_token_type}'. Allowed task token types are: {config['ALLOWED_TASK_TOKEN_TYPES']}"
            )

        # get and validate the `expires_in` parameter
        max_ttl = config.get("MAX_ACCESS_TOKEN_TTL", 3600)
        default_ttl = max_ttl
        if task_token_type:
            # the classic token TTLs only apply to task tokens if TTLs are not configured for
            # this specific task token type
            default_ttl, max_ttl = get_task_token_ttls(task_token_type)
        try:
            expires_in = int(flask.request.args.get("expires_in", default_ttl))
        except ValueError:
            raise UserError(
                f"Invalid 'expires_in' value '{flask.request.args['expires_in']}'"
            )
        if expires_in <= 0:
            raise UserError(
                f"Invalid 'expires_in' value '{flask.request.args['expires_in']}'"
            )

        # check `expires_in` against the max expiration allowed
        if expires_in > max_ttl:
            raise UserError(
                f"Requested 'expires_in' value '{expires_in}s' is greater than the max allowed '({max_ttl}s)'"
            )

        # The api key and the user's access are checked before the DPoP proof, so that a
        # caller who will be refused anyway never gets a nonce.
        api_key_claims, user = validate_api_key(api_key, expires_in)

        # `user` is None when the api key validates but the user it names no longer
        # exists for some reason; such a user holds no policies and so cannot be granted
        # a task token
        if task_token_type and not (
            user
            and can_user_get_task_token(
                task_token_type, expires_in, username=user.username
            )
        ):
            raise Forbidden(
                f"You do not have access to obtain '{task_token_type}' tokens, or you do not have access to the token lifetime you requested"
            )

        # If DPOP_ENABLED, task tokens require DPoP proof
        cnf_claim = None
        if task_token_type and config["DPOP_ENABLED"]:
            # For the header: the underlying flask library handles case-insensitivity required
            dpop_header = flask.request.headers.get("DPoP", "")

            request_method = flask.request.method
            # `htu` must match the URL the client signed. The path comes from the
            # request because this resource is registered at several paths; the origin
            # comes from config because flask's URL can reflect internal k8s routing.
            request_url = f"{config['BASE_URL'].rstrip('/')}{flask.request.path}"

            logger.debug(f"using request_method: {request_method}")
            logger.debug(f"using request_url: {request_url}")

            try:
                _, client_jwk = validate_dpop_proof(
                    dpop_header=dpop_header,
                    request_method=request_method,
                    request_url=request_url,
                    unvalidated_access_token=None,
                    require_nonce=True,
                    secret=config["DPOP_SHARED_SECRET"],
                    as_resource_server=False,
                    jti_seen_callback=jti_seen,
                )
                cnf_claim = {"jkt": client_jwk.thumbprint()}
            except InvalidNonceErrorAuthorizationServer as invalid_nonce_error:
                # early error return with new nonce for client to resend
                return (
                    invalid_nonce_error.json,
                    invalid_nonce_error.code,
                    invalid_nonce_error.error_headers,
                )
            except ValueError as exc:
                logger.info(f"Rejecting DPoP request: {exc}")
                raise UserError("Invalid DPoP request")
            except Exception as exc:
                logger.error(f"Unknown error validating DPoP request: {exc}")
                raise UserError("Error validating DPoP request")

        result = create_user_access_token(
            flask.current_app.keypairs[0],
            api_key_claims,
            user,
            expires_in,
            task_token_type=task_token_type,
            cnf=cnf_claim,
        )

        return flask.jsonify(dict(access_token=result))
