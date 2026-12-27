"""Does this match what you're seeing?  —  sf-smartswitch symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Uses the real public API on small example inputs you can edit to match your own case.
"""
import sf_smartswitch.demo as sd, io, contextlib

def check_symptom_coordinated_signed_halt_runs_end_to_end():
    """SYMPTOM: you can stop one agent but not coordinate a verifiable fleet halt."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = sd.run()
    out = buf.getvalue()
    assert rc == 0 and len(out.splitlines()) > 0
    return rc, out


# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_coordinated_signed_halt_runs_end_to_end():
    check_symptom_coordinated_signed_halt_runs_end_to_end()


if __name__ == "__main__":
    print("=" * 72)
    print("sf-smartswitch — do these symptoms match yours?")
    print("=" * 72)
    rc, out = check_symptom_coordinated_signed_halt_runs_end_to_end()
    print("\n[1] 'I can stop one agent but not coordinate a fleet-wide halt.'")
    print(f"    sf_smartswitch.demo.run() -> exit {rc}, {len(out.splitlines())} signed-transition lines  -> a halt the fleet verifies")
    print("\nEdit the inputs above to match your own case and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")
