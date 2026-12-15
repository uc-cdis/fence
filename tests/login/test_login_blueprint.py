from urllib.parse import urlencode

import pytest

from fence.config import config
from fence.blueprints.login import (
    get_all_upstream_idps,
    get_cilogon_idp_discovery,
    UPSTREAM_IDP_CACHE,
)


def test_get_all_upstream_idps(get_all_upstream_idps_data_patcher):
    """
    Check that `get_all_upstream_idps` parses the XML MDQ data at
    `tests/data/incommon_mdq_data_extract.xml` as expected.
    """
    res = get_all_upstream_idps(
        "generic_mdq_discovery",
        "https://generic_mdq_discovery/get-all-idps",
        "xml-mdq-v1.0",
    )
    assert res == [
        {"idp": "urn:mace:incommon:osu.edu", "name": "Ohio State University"},
        {"idp": "urn:mace:incommon:uchicago.edu", "name": "University of Chicago"},
        {
            # example of choosing the 1st provided value when the display name is not
            # available in English
            "idp": "https://idp.uca.fr/idp/shibboleth",
            "name": "Université Clermont Auvergne",
        },
        {"idp": "urn:mace:incommon:nmu.edu", "name": "Northern Michigan University"},
        {
            "idp": "https://login.restena.lu/simplesamlphp/saml2/idp/metadata.php",
            "name": "RESTENA Users",
        },
        {
            # example of falling back on OrganizationDisplayName because DisplayName
            # is not provided,
            # and example of choosing English when the display name is available in
            # multiple languages including English
            "idp": "https://idp-proxy.ugd.edu.mk",
            "name": "Goce Delcev University, Stip",
        },
    ]


def test_default_login(app, client, get_all_upstream_idps_data_patcher):
    r = client.get("/login")
    assert r.status_code == 200, r.data
    response_json = r.json
    assert "default_provider" in response_json
    response_default = response_json["default_provider"]
    configured_logins = config["LOGIN_OPTIONS"]
    default_idp = config["DEFAULT_LOGIN_IDP"]

    # Check default IdP is correct.
    assert response_default["idp"] == default_idp
    names_for_this_idp = [
        login_details["name"]
        for login_details in configured_logins
        if login_details["idp"] == default_idp
    ]
    assert response_default["name"] in names_for_this_idp


@pytest.mark.parametrize(
    "login_option",
    [
        pytest.param(login_option, id=login_option["name"])
        for login_option in config["LOGIN_OPTIONS"]
    ],
)
def test_enabled_logins(app, client, login_option, get_all_upstream_idps_data_patcher):
    r = client.get("/login")
    assert r.status_code == 200, r.data
    response_json = r.json
    assert "providers" in response_json
    response_providers = response_json["providers"]

    # Check all providers in the response have the expected idp, name, URLs,
    # description and secondary information
    response_provider = next(
        (
            # this assumes (idp, name) couples in test config are unique
            provider
            for provider in response_providers
            if provider["idp"] == login_option["idp"]
            and provider["name"] == login_option["name"]
        ),
        None,
    )
    assert (
        response_provider
    ), 'Configured login option "{}" not in /login response: {}'.format()
    if "desc" in login_option:
        assert response_provider["desc"] == login_option["desc"]
    if "secondary" in login_option:
        assert response_provider["secondary"] == login_option["secondary"]
    if "upstream_idps" in login_option or "shib_idps" in login_option:
        # check `upstream_idps`, fallback to `shib_idps`. Handle "*" which means "all IdPs".
        login_option_upstream_idps = login_option.get(
            "upstream_idps", login_option.get("shib_idps")
        )
        if login_option_upstream_idps == "*":
            # UPSTREAM_IDP_CACHE should have been populated during `client.get("/login")`
            login_option_upstream_idps = [
                idp["idp"]
                for idp in UPSTREAM_IDP_CACHE.get(
                    f"all_{login_option['idp']}_upstream_idps"
                )
                or []
            ]

        # each IdP in the login_option "upstream_idps" should have a corresponding URL in the
        # list of IdP URLs returned by the /login endpoint
        login_urls = [url_info["url"] for url_info in response_provider["urls"]]
        for upstream_idp in login_option_upstream_idps:
            assert any(
                urlencode({"idp": upstream_idp}) in url for url in login_urls
            ), 'IdP "{}": upstream_idp param "{}", encoded "{}", is not in provider\'s login URLs: {}'.format(
                login_option["name"],
                upstream_idp,
                urlencode({"idp": upstream_idp}),
                response_provider["urls"],
            )

        # the /login endpoint should only return URLs for IdPs configured as "upstream_idps"
        if login_option_upstream_idps:
            assert len(login_option_upstream_idps) == len(
                login_urls
            ), f"URL mismatch for IdP '{login_option['name']}'"

    # all IdP URLs returned by the /login endpoint should match an existing app route
    app_routes = [url_map_rule.rule for url_map_rule in app.url_map._rules]
    login_urls = {
        url_info["url"].replace(config["BASE_URL"], "").split("?")[0]
        for url_info in response_provider["urls"]
    }
    assert all(url in app_routes for url in login_urls)


@pytest.mark.parametrize(
    "description, target_provider, hide_idps, expected_hidden_names",
    [
        (
            "Provider with shib_idps=*",
            "MDQ discovery all providers",
            ["https://idp.uca.fr/idp/shibboleth", "urn:mace:incommon:osu.edu"],
            ["Université Clermont Auvergne", "Ohio State University"],
        ),
        (
            "Provider with shib_idps=[list_values]",
            "Shibboleth Login some providers",
            ["urn:mace:incommon:uchicago.edu"],
            ["University of Chicago"],
        ),
        (
            "hide_idps value not in provider shib_idps",
            "Shibboleth Login some providers",
            ["https://idp-proxy.ugd.edu.mk"],
            [],
        ),
    ],
)
def test_hide_idps_logins(
    app,
    client,
    description,
    target_provider,
    hide_idps,
    expected_hidden_names,
    get_all_upstream_idps_data_patcher,
):

    # Start with empty HIDE_IDPS in config
    config["HIDE_IDPS"] = []
    r = client.get("/login")

    assert r.status_code == 200, r.data
    response_json = r.json
    assert "providers" in response_json
    response_providers = response_json["providers"]
    response_provider = next(
        (
            provider
            for provider in response_providers
            if provider["name"] == target_provider
        ),
        None,
    )
    assert (
        response_provider
    ), 'Configured login option "{}" not in /login response: {}'.format()
    all_names = [x["name"] for x in response_provider["urls"]]
    length_no_hides = len(all_names)
    # expected length depends on patcher values.
    assert length_no_hides >= 2, "Provider name list is shorter than expected"
    assert all(name in all_names for name in expected_hidden_names)

    # set HIDE_IDPS in config
    config["HIDE_IDPS"] = hide_idps
    r = client.get("/login")

    assert r.status_code == 200, r.data
    response_json = r.json
    assert "providers" in response_json
    response_providers = response_json["providers"]
    response_provider = next(
        (
            provider
            for provider in response_providers
            if provider["name"] == target_provider
        ),
        None,
    )
    assert (
        response_provider
    ), 'Configured login option "{}" not in /login response: {}'.format()
    new_names = [x["name"] for x in response_provider["urls"]]
    assert len(new_names) == length_no_hides - len(
        expected_hidden_names
    ), "Provider name list is incorrect length"
    # names have been removed
    assert all(name not in new_names for name in expected_hidden_names)
    assert set(new_names) == set(all_names) - set(expected_hidden_names)


CILOGON_IDP_LIST_URL = "https://cilogon.org/idplist/"
CILOGON_CACHE_KEY = "all_cilogon_upstream_idps"


@pytest.fixture(scope="function")
def cilogon_idp_discovery(monkeypatch, get_all_upstream_idps_data_patcher):
    """
    Add CILogon login options that set `upstream_idps`, which enables the
    CILogon IdP discovery. The default "CILogon Login" option from
    `test-fence-config.yaml` is kept: it does not set `upstream_idps`.
    """
    other_login_options = [
        option for option in config["LOGIN_OPTIONS"] if option["idp"] != "cilogon"
    ]
    monkeypatch.setitem(
        config,
        "LOGIN_OPTIONS",
        other_login_options
        + [
            {"name": "CILogon Login", "idp": "cilogon"},
            {
                "name": "CILogon Login all providers",
                "idp": "cilogon",
                "upstream_idps": "*",
            },
            {
                "name": "CILogon Login some providers",
                "idp": "cilogon",
                "upstream_idps": [
                    "urn:mace:incommon:uchicago.edu",
                    "http://google.com/accounts/o8/id",
                ],
            },
        ],
    )
    UPSTREAM_IDP_CACHE.delete(CILOGON_CACHE_KEY)
    yield
    UPSTREAM_IDP_CACHE.delete(CILOGON_CACHE_KEY)


def test_get_all_upstream_idps_cilogon_format(get_all_upstream_idps_data_patcher):
    """
    Check that `get_all_upstream_idps` parses the CILogon IdP list: entries without
    `EntityID` are skipped, and the name falls back to OrganizationName.
    """
    res = get_all_upstream_idps("cilogon", CILOGON_IDP_LIST_URL, "cilogon-json")
    assert res == [
        {"idp": "urn:mace:incommon:uchicago.edu", "name": "University of Chicago"},
        {"idp": "urn:mace:incommon:osu.edu", "name": "Ohio State University"},
        {"idp": "http://google.com/accounts/o8/id", "name": "Google"},
        {"idp": "https://idp.example.org/no-display-name", "name": "Example Org"},
    ]


def _get_login_provider_urls(client, provider_name):
    r = client.get("/login")
    assert r.status_code == 200, r.data
    provider = next(
        (p for p in r.json["providers"] if p["name"] == provider_name), None
    )
    assert provider, f'Login option "{provider_name}" not in /login response'
    return provider["urls"]


@pytest.mark.parametrize(
    "target_provider, hide_idps, expected_names",
    [
        (
            "CILogon Login all providers",
            [],
            [
                "University of Chicago",
                "Ohio State University",
                "Google",
                "Example Org",
            ],
        ),
        (
            "CILogon Login all providers",
            ["urn:mace:incommon:osu.edu", "http://google.com/accounts/o8/id"],
            ["University of Chicago", "Example Org"],
        ),
        (
            "CILogon Login some providers",
            ["http://google.com/accounts/o8/id"],
            ["University of Chicago"],
        ),
        (
            "CILogon Login some providers",
            ["urn:mace:incommon:osu.edu"],  # not in this option's upstream_idps
            ["University of Chicago", "Google"],
        ),
        (
            # no `upstream_idps` but HIDE_IDPS is set: all the non-hidden IdPs
            "CILogon Login",
            ["urn:mace:incommon:osu.edu"],
            ["University of Chicago", "Google", "Example Org"],
        ),
    ],
)
def test_cilogon_idp_discovery_logins(
    app,
    client,
    monkeypatch,
    cilogon_idp_discovery,
    target_provider,
    hide_idps,
    expected_names,
):
    """
    With CILogon IdP discovery configured, `/login` returns one URL per CILogon
    upstream IdP, excluding the IdPs in HIDE_IDPS, and each URL matches the
    `/login/cilogon` route with an `idp` query parameter.
    """
    monkeypatch.setitem(config, "HIDE_IDPS", hide_idps)

    urls = _get_login_provider_urls(client, target_provider)

    assert sorted(u["name"] for u in urls) == sorted(expected_names)
    login_url = config["BASE_URL"].rstrip("/") + "/login/cilogon"
    for url_info in urls:
        assert url_info["url"].startswith(login_url + "?idp=")
        assert not any(
            urlencode({"idp": hidden}) in url_info["url"] for hidden in hide_idps
        )
    app_routes = [url_map_rule.rule for url_map_rule in app.url_map._rules]
    assert "/login/cilogon" in app_routes


def test_cilogon_login_without_upstream_idps_or_hide_idps(
    client, monkeypatch, cilogon_idp_discovery
):
    """
    Without `upstream_idps` and HIDE_IDPS, the CILogon option is a plain CILogon login:
    a single URL without `idp`, and the CILogon IdP list is not fetched.
    """
    monkeypatch.setitem(config, "HIDE_IDPS", [])
    # keep only the plain CILogon option: `/login` processes all the options, and the
    # other CILogon options set `upstream_idps`, which would fetch the IdP list
    monkeypatch.setitem(
        config,
        "LOGIN_OPTIONS",
        [
            option
            for option in config["LOGIN_OPTIONS"]
            if option["idp"] != "cilogon" or option["name"] == "CILogon Login"
        ],
    )

    urls = _get_login_provider_urls(client, "CILogon Login")

    login_url = config["BASE_URL"].rstrip("/") + "/login/cilogon"
    assert urls == [{"name": "CILogon Login", "url": login_url}]
    assert not UPSTREAM_IDP_CACHE.has(CILOGON_CACHE_KEY)


@pytest.mark.parametrize(
    "configured_idp_discovery, expected_url, expected_format",
    [
        # omitted: both defaults
        (None, CILOGON_IDP_LIST_URL, "cilogon-json"),
        ({}, CILOGON_IDP_LIST_URL, "cilogon-json"),
        # empty values: defaults
        ({"url": "", "format": ""}, CILOGON_IDP_LIST_URL, "cilogon-json"),
        # only `url` set: default `format`
        (
            {"url": "https://test.cilogon.org/idplist/"},
            "https://test.cilogon.org/idplist/",
            "cilogon-json",
        ),
        # both set
        (
            {"url": "https://test.cilogon.org/idplist/", "format": "cilogon-json"},
            "https://test.cilogon.org/idplist/",
            "cilogon-json",
        ),
    ],
)
def test_get_cilogon_idp_discovery(
    monkeypatch, configured_idp_discovery, expected_url, expected_format
):
    """
    `OPENID_CONNECT.cilogon.idp_discovery` keys override the CILogon defaults, and
    omitted or empty keys fall back to the defaults.
    """
    if configured_idp_discovery is None:
        monkeypatch.delitem(
            config["OPENID_CONNECT"]["cilogon"], "idp_discovery", raising=False
        )
    else:
        monkeypatch.setitem(
            config["OPENID_CONNECT"]["cilogon"],
            "idp_discovery",
            configured_idp_discovery,
        )

    assert get_cilogon_idp_discovery() == {
        "url": expected_url,
        "format": expected_format,
    }


def test_cilogon_idp_discovery_from_config(client, monkeypatch, cilogon_idp_discovery):
    """
    The CILogon IdP list is fetched from `OPENID_CONNECT.cilogon.idp_discovery.url`
    when it is configured, but configuring it does not turn the plain CILogon option
    into a list of IdPs.
    """
    import fence.blueprints.login

    test_idp_list_url = "https://test.cilogon.org/idplist/"
    monkeypatch.setitem(config, "HIDE_IDPS", [])
    monkeypatch.setitem(
        config["OPENID_CONNECT"]["cilogon"],
        "idp_discovery",
        {"url": test_idp_list_url},
    )

    login_url = config["BASE_URL"].rstrip("/") + "/login/cilogon"
    assert _get_login_provider_urls(client, "CILogon Login") == [
        {"name": "CILogon Login", "url": login_url}
    ]
    assert sorted(
        u["name"]
        for u in _get_login_provider_urls(client, "CILogon Login all providers")
    ) == sorted(
        ["University of Chicago", "Ohio State University", "Google", "Example Org"]
    )
    fetched_urls = [
        call.args[0] for call in fence.blueprints.login.fetch_url_data.call_args_list
    ]
    assert test_idp_list_url in fetched_urls
    assert CILOGON_IDP_LIST_URL not in fetched_urls


def test_cilogon_upstream_idp_in_hide_idps_is_excluded(
    client, monkeypatch, cilogon_idp_discovery
):
    """
    An IdP that is both in a login option's `upstream_idps` and in HIDE_IDPS is
    excluded with a warning instead of raising an error, even if it is not in the
    discovered IdP list.
    """
    from unittest.mock import MagicMock

    import fence.blueprints.login

    not_discovered_idp = "https://idp.example.org/not-in-cilogon-list"
    monkeypatch.setitem(
        config,
        "HIDE_IDPS",
        ["http://google.com/accounts/o8/id", not_discovered_idp],
    )
    some_providers = next(
        option
        for option in config["LOGIN_OPTIONS"]
        if option["name"] == "CILogon Login some providers"
    )
    monkeypatch.setitem(
        some_providers,
        "upstream_idps",
        some_providers["upstream_idps"] + [not_discovered_idp],
    )
    mock_logger = MagicMock()
    monkeypatch.setattr(fence.blueprints.login, "logger", mock_logger)

    urls = _get_login_provider_urls(client, "CILogon Login some providers")

    assert [u["name"] for u in urls] == ["University of Chicago"]
    warnings = [call.args[0] for call in mock_logger.warning.call_args_list]
    for hidden in ["http://google.com/accounts/o8/id", not_discovered_idp]:
        assert any(
            f'"CILogon Login some providers": IdP "{hidden}" has been excluded' in w
            for w in warnings
        ), warnings


def test_cilogon_upstream_idp_not_in_idp_list_is_excluded(
    client, monkeypatch, cilogon_idp_discovery
):
    """
    A CILogon `upstream_idps` value that is not in the CILogon IdP list is excluded
    with a warning instead of raising an error, and `/login` still lists the other
    login options.
    """
    from unittest.mock import MagicMock

    import fence.blueprints.login

    unknown_idp = "https://idp.example.org/not-in-cilogon-list"
    monkeypatch.setitem(config, "HIDE_IDPS", [])
    some_providers = next(
        option
        for option in config["LOGIN_OPTIONS"]
        if option["name"] == "CILogon Login some providers"
    )
    monkeypatch.setitem(
        some_providers,
        "upstream_idps",
        some_providers["upstream_idps"] + [unknown_idp],
    )
    mock_logger = MagicMock()
    monkeypatch.setattr(fence.blueprints.login, "logger", mock_logger)

    r = client.get("/login")
    assert r.status_code == 200, r.data
    provider_names = [p["name"] for p in r.json["providers"]]
    assert "CILogon Login all providers" in provider_names

    urls = _get_login_provider_urls(client, "CILogon Login some providers")
    assert sorted(u["name"] for u in urls) == ["Google", "University of Chicago"]
    assert not any(urlencode({"idp": unknown_idp}) in u["url"] for u in urls)
    warnings = [call.args[0] for call in mock_logger.warning.call_args_list]
    assert any(
        f'IdP "{unknown_idp}" has been excluded because it does not exist in the CILogon IdP list'
        in w
        for w in warnings
    ), warnings
