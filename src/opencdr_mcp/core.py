"""Standalone IAM Core operations through the Deploy client."""

from opencdr_deploy.core_api import CoreAPI

from .fleet import FleetConnection, FleetError, iam_errors, request_path


class CoreTarget:
    def __init__(self, config):
        identity = config.get("deployment")
        if not isinstance(identity, dict) or set(identity) != {
            "account_id",
            "home_region",
            "stage",
        }:
            raise FleetError("IAM Core requires account_id, home_region and stage")
        connection = FleetConnection(
            config.get("url", ""),
            config.get("aws_profile", ""),
            identity["account_id"],
            identity["home_region"],
            identity["stage"],
            identity=config.get("identity"),
        )
        connection.validate()
        access = config.get("access", "operator")
        if not isinstance(access, str) or access not in {
            "observer",
            "delivery",
            "triage",
            "operator",
            "responder",
            "administrator",
        }:
            raise FleetError("Invalid Core management access")
        self.connection = connection
        self.identity = dict(identity)
        self.report = None
        with iam_errors():
            self.client = CoreAPI(
                {
                    "url": connection.url,
                    "deployment": self.identity,
                    "aws_profile": connection.aws_profile,
                    "access": access,
                    "identity": dict(connection.identity) if connection.identity else None,
                }
            )

    def verify(self):
        self.report = None
        with iam_errors():
            try:
                self.report = self.client.verify()
            except AttributeError as error:
                raise FleetError("Invalid Core capability report") from error
        return self.report

    def request(self, method, path, **kwargs):
        if set(kwargs) - {"json", "params"}:
            raise FleetError("Unsupported Core request options")
        path = request_path(path, kwargs.get("params"), "/")
        if self.report is None:
            self.verify()
        with iam_errors(method):
            return self.client.request(method, path, kwargs.get("json"))
