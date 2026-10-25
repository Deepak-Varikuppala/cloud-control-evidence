"""Control register.

Each check is a plain function decorated with @control(...). The decorator records the
control's metadata next to the code that tests it, so the control matrix in the
documentation and the workpaper is generated from the same source as the tests and
cannot drift out of step with them.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from .models import Control, Outcome, Risk

if TYPE_CHECKING:
    from .context import AwsContext

CheckFn = Callable[["AwsContext"], Outcome]

_REGISTRY: dict[str, tuple[Control, CheckFn]] = {}


def control(
    *,
    control_id: str,
    title: str,
    domain: str,
    objective: str,
    test_procedure: str,
    pass_criteria: str,
    cis_reference: str,
    risk: Risk,
    scope: str = "global",
) -> Callable[[CheckFn], CheckFn]:
    if scope not in {"global", "regional"}:
        raise ValueError(f"scope must be 'global' or 'regional', got {scope!r}")

    def decorator(fn: CheckFn) -> CheckFn:
        if control_id in _REGISTRY:
            raise ValueError(f"Duplicate control id {control_id}")
        _REGISTRY[control_id] = (
            Control(
                control_id=control_id,
                title=title,
                domain=domain,
                objective=objective,
                test_procedure=test_procedure,
                pass_criteria=pass_criteria,
                cis_reference=cis_reference,
                risk=risk,
                scope=scope,
            ),
            fn,
        )
        return fn

    return decorator


def all_controls() -> list[tuple[Control, CheckFn]]:
    """Every registered control, in control id order."""
    _load_checks()
    return [_REGISTRY[k] for k in sorted(_REGISTRY, key=sort_key)]


def get_controls(ids: list[str] | None) -> list[tuple[Control, CheckFn]]:
    controls = all_controls()
    if not ids:
        return controls
    wanted = {i.strip().upper() for i in ids}
    unknown = wanted - {c.control_id for c, _ in controls}
    if unknown:
        raise KeyError(f"Unknown control id(s): {', '.join(sorted(unknown))}")
    return [(c, fn) for c, fn in controls if c.control_id in wanted]


_DOMAIN_ORDER = {"IAM": 0, "LOG": 1, "DAT": 2, "NET": 3, "CRY": 4}


def sort_key(control_id: str) -> tuple[int, str]:
    prefix = control_id.split("-")[0]
    return (_DOMAIN_ORDER.get(prefix, 99), control_id)


def _load_checks() -> None:
    # Importing the modules runs their decorators and fills the register.
    from .checks import (  # noqa: F401
        crypto,
        data_protection,
        identity,
        logging_monitoring,
        network,
    )
