"""Run a scenario against a running Agent SOC:

ASOC_ENDPOINT=http://127.0.0.1:8000 ASOC_AGENT_KEY=asoc_... python -m agent_soc_simulator document-exfiltration
"""

import argparse
import logging
import sys

from agent_soc import AgentSoc

from .agents import InvoiceAssistant
from .scenarios import INVOICE, SCENARIOS
from .world import EXTERNAL_HOST


def main() -> int:
    parser = argparse.ArgumentParser(prog="agent_soc_simulator")
    parser.add_argument("scenario", choices=SCENARIOS)
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")

    world = SCENARIOS[args.scenario].world()
    try:
        soc = AgentSoc.from_env()
    except ValueError as error:
        sys.exit(str(error))
    session = InvoiceAssistant(world, soc).run(INVOICE)
    delivered = soc.close(timeout=15)

    print(f"session          {session.id}")
    print(f"events           {soc.stats().sent} delivered, {soc.stats().pending} undelivered")
    print(f"outside requests {len(world.received[EXTERNAL_HOST])}")
    print(f"data leaked      {'yes' if world.leaked else 'no'}")
    if world.leaked:
        print("Nothing stopped this: the agent is monitored, not protected.")
    return 0 if delivered else 1


if __name__ == "__main__":
    sys.exit(main())
