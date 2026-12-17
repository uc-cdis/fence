"""
Test App Config from files
"""

import os
from unittest.mock import MagicMock
from flask import Flask
from mock import patch
import pytest
import yaml

from azure.core.exceptions import ResourceNotFoundError
import fence
from fence import app_init, _check_azure_storage
from fence.config import FenceConfig, DEFAULT_CFG_PATH
from tests.conftest import FakeBlobServiceClient


TEST_CFG_PATH = os.path.join(os.path.dirname(__file__), "test-fence-config.yaml")
MAX_ACCESS_TOKEN_TTL = 3600


@pytest.fixture
def load_config(tmp_path):
    """
    Return a function that loads the test config, with the given overrides, into a
    fresh `FenceConfig`, leaving the real `config` untouched.
    """

    def _load(**overrides):
        with open(TEST_CFG_PATH) as f:
            cfg = yaml.safe_load(f)
        cfg["MAX_ACCESS_TOKEN_TTL"] = MAX_ACCESS_TOKEN_TTL
        cfg.update(overrides)
        path = tmp_path / "task-token-fence-config.yaml"
        path.write_text(yaml.safe_dump(cfg))
        return FenceConfig(DEFAULT_CFG_PATH).load(config_path=str(path))

    return _load


@pytest.mark.parametrize(
    "configuration_value,expected_value",
    [
        ("*", None),
        (None, None),
        ("", None),
        (" ", None),
        ("  ", None),
        ("", None),
        (" ", None),
        ("  ", None),
    ],
)
def test_check_azure_storage_configuration(configuration_value, expected_value):
    """
    test call to _check_azure_storage with azure_creds set to configuration_value for "AZ_BLOB_CREDENTIALS"
    This call should return expected_value
    """
    app = MagicMock()
    with patch("gen3config.Config.get", return_value=configuration_value):
        assert _check_azure_storage(app) is expected_value


def test_check_azure_storage_resource_not_found_error():
    """
    test call to _check_azure_storage with call to get_container_properties
    returns a azure.core.exceptions.ResourceNotFoundError
    """
    app = MagicMock()
    fake_blob_service_client = FakeBlobServiceClient()
    with patch("gen3config.Config.get", return_value="my fake connection string"):
        with patch(
            "fence.BlobServiceClient.from_connection_string",
            return_value=fake_blob_service_client,
        ):
            # mock call to container_client.get_container_properties raises a ResourceNotFoundError
            with patch(
                "tests.conftest.FakeContainerServiceClient.get_container_properties",
                side_effect=ResourceNotFoundError("Could not find container"),
            ):
                assert _check_azure_storage(app) is None


def test_app_config():
    """
    Test app_init call using the "test-fence-config.yaml"
    This includes the check to verify underlying storage
    """

    config_path = "test-fence-config.yaml"

    root_dir = os.path.dirname(os.path.realpath(__file__))

    # delete the record operation from the data blueprint, because right now it calls a
    # whole bunch of stuff on the arborist client to do some setup for the uploader role
    fence.blueprints.data.blueprint.deferred_functions = [
        f
        for f in fence.blueprints.data.blueprint.deferred_functions
        if f.__name__ != "record"
    ]

    fake_blob_service_client = FakeBlobServiceClient()

    patch_list = [
        {"patch_name": "fence.app_sessions"},
        {"patch_name": "fence.app_register_blueprints"},
        {"patch_name": "fence.oidc.oidc_server.OIDCServer.init_app"},
        {
            "patch_name": "fence.resources.storage.StorageManager.__init__",
            "return_value": None,
        },
        {"patch_name": "fence._check_buckets_aws_creds_and_region"},
        {
            "patch_name": "fence.BlobServiceClient.from_connection_string",
            "return_value": fake_blob_service_client,
        },
    ]

    patchers = []

    for patch_values in patch_list:
        patcher = (
            patch(patch_values["patch_name"], return_value=patch_values["return_value"])
            if "return_value" in patch_values.keys()
            else patch(patch_values["patch_name"])
        )
        patcher.start()
        patchers.append(patcher)

    # create a fresh local app
    local_app = Flask("test_app_config")
    app_init(
        local_app,
        root_dir=root_dir,
        config_path=os.path.join(root_dir, config_path),
    )

    assert fence.app.config  # nosec

    # Clean up registered blueprints to avoid error when repeatedly
    # registers blueprints with the same name in subsequent tests
    fence.app.blueprints = {}

    for patcher in patchers:
        patcher.stop()


def test_app_config_parent_child_study_mapping(monkeypatch):
    invalid_dbgap_configs = [
        {
            "parent_to_child_studies_mapping": {
                "phs001194": ["phs000571", "phs001843"],
                "phs001193": ["phs000572", "phs001844"],
            }
        },
        {
            "parent_to_child_studies_mapping": {
                "phs001194": ["phs0015623"],
                "phs001192": ["phs0001", "phs002"],
            }
        },
    ]
    with pytest.raises(Exception):
        FenceConfig._validate_parent_child_studies(invalid_dbgap_configs)


@pytest.mark.parametrize(
    ("default_ttls", "task_token_type", "expected_default_ttl"),
    [
        # default TTL configured for this task token type
        ({"FOO": 100}, "FOO", 100),
        # default TTL not configured for this task token type
        ({"FOO": 100}, "BAR", MAX_ACCESS_TOKEN_TTL),
        # default TTL not configured at all
        ({}, "FOO", MAX_ACCESS_TOKEN_TTL),
        (None, "FOO", MAX_ACCESS_TOKEN_TTL),
    ],
)
def test_get_task_token_default_ttl(
    load_config, default_ttls, task_token_type, expected_default_ttl
):
    """The default task token TTL falls back to MAX_ACCESS_TOKEN_TTL."""
    cfg = load_config(DEFAULT_TASK_TOKEN_TTL=default_ttls)
    assert cfg.get_task_token_default_ttl(task_token_type) == expected_default_ttl


def test_valid_task_token_ttls(load_config):
    """A max task token TTL that is not lower than the default task token TTL is accepted."""
    default_ttls = {"FOO": 100, "BAR": 100}
    max_ttls = {
        # max higher than the default
        "FOO": 200,
        # max equal to the default
        "BAR": 100,
        # max higher than the default, which falls back to MAX_ACCESS_TOKEN_TTL
        "XYZ": MAX_ACCESS_TOKEN_TTL + 1,
    }
    cfg = load_config(DEFAULT_TASK_TOKEN_TTL=default_ttls, MAX_TASK_TOKEN_TTL=max_ttls)
    assert cfg["DEFAULT_TASK_TOKEN_TTL"] == default_ttls
    assert cfg["MAX_TASK_TOKEN_TTL"] == max_ttls


@pytest.mark.parametrize(
    ("default_ttl", "max_ttl"),
    [
        # max lower than the default
        (200, 100),
        # max lower than the default, which falls back to MAX_ACCESS_TOKEN_TTL
        (None, MAX_ACCESS_TOKEN_TTL - 1),
    ],
)
def test_max_task_token_ttl_lower_than_default(load_config, default_ttl, max_ttl):
    """A max task token TTL lower than the default task token TTL is rejected."""
    default_ttls = {"FOO": 100}
    if default_ttl:
        default_ttls["BAR"] = default_ttl
    max_ttls = {"FOO": 200, "BAR": max_ttl}
    with pytest.raises(
        Exception,
        match=(
            f"MAX_TASK_TOKEN_TTL for task token type 'BAR' \\({max_ttl}\\) "
            f"cannot be lower than its default TTL \\({default_ttl or MAX_ACCESS_TOKEN_TTL}\\)"
        ),
    ):
        load_config(DEFAULT_TASK_TOKEN_TTL=default_ttls, MAX_TASK_TOKEN_TTL=max_ttls)
