"""The probe list, kept in one place."""

from issuegap.probes.auth_fields import AuthFieldsProbe
from issuegap.probes.base import Probe
from issuegap.probes.chain_anchor import ChainAnchorProbe
from issuegap.probes.cli_contract import CliContractProbe

ALL_PROBES: tuple[type[Probe], ...] = (
    CliContractProbe,
    AuthFieldsProbe,
    ChainAnchorProbe,
)


def all_probes() -> list[Probe]:
    return [probe() for probe in ALL_PROBES]
