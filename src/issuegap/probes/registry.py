"""The probe list, kept in one place."""

from issuegap.probes.assert_statements import AssertStatementsProbe
from issuegap.probes.auth_fields import AuthFieldsProbe
from issuegap.probes.base import Probe
from issuegap.probes.chain_anchor import ChainAnchorProbe
from issuegap.probes.cli_contract import CliContractProbe
from issuegap.probes.documented_commands import DocumentedCommandsProbe
from issuegap.probes.duplicate_dict_key import DuplicateDictKeyProbe
from issuegap.probes.entry_points import EntryPointProbe
from issuegap.probes.hardcoded_secrets import HardcodedSecretsProbe
from issuegap.probes.http_timeouts import HttpTimeoutsProbe
from issuegap.probes.missing_encoding import MissingEncodingProbe
from issuegap.probes.index_continuity import IndexContinuityProbe
from issuegap.probes.mutable_defaults import MutableDefaultsProbe
from issuegap.probes.pinned_head import PinnedHeadProbe
from issuegap.probes.shell_command_injection import ShellCommandInjectionProbe
from issuegap.probes.unclosed_files import UnclosedFilesProbe
from issuegap.probes.unhandled_os_error import UnhandledOsErrorProbe
from issuegap.probes.version_drift import VersionDriftProbe
from issuegap.probes.weak_hash import WeakHashProbe

ALL_PROBES: tuple[type[Probe], ...] = (
    CliContractProbe,
    AuthFieldsProbe,
    ChainAnchorProbe,
    PinnedHeadProbe,
    UnhandledOsErrorProbe,
    IndexContinuityProbe,
    MutableDefaultsProbe,
    VersionDriftProbe,
    DocumentedCommandsProbe,
    UnclosedFilesProbe,
    HttpTimeoutsProbe,
    WeakHashProbe,
    EntryPointProbe,
    HardcodedSecretsProbe,
    MissingEncodingProbe,
    AssertStatementsProbe,
    DuplicateDictKeyProbe,
    ShellCommandInjectionProbe,
)


def all_probes() -> list[Probe]:
    return [probe() for probe in ALL_PROBES]
