"""The probe list, kept in one place."""

from issuegap.probes.auth_fields import AuthFieldsProbe
from issuegap.probes.base import Probe
from issuegap.probes.chain_anchor import ChainAnchorProbe
from issuegap.probes.cli_contract import CliContractProbe
from issuegap.probes.index_continuity import IndexContinuityProbe
from issuegap.probes.mutable_defaults import MutableDefaultsProbe
from issuegap.probes.pinned_head import PinnedHeadProbe
from issuegap.probes.unhandled_os_error import UnhandledOsErrorProbe

ALL_PROBES: tuple[type[Probe], ...] = (
    CliContractProbe,
    AuthFieldsProbe,
    ChainAnchorProbe,
    PinnedHeadProbe,
    UnhandledOsErrorProbe,
    IndexContinuityProbe,
    MutableDefaultsProbe,
)


def all_probes() -> list[Probe]:
    return [probe() for probe in ALL_PROBES]
