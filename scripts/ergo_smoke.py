"""Optional paid integration check using only the fictional demo; never run by CI."""

import json

from devflight.advisor import advise
from devflight.demo import demo_report

if __name__ == "__main__":
    print(json.dumps(advise(demo_report()), indent=2))
