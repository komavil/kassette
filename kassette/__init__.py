"""kassette — virtual LTO tape library appliance (mhVTL driven by a web interface)."""
__version__ = "0.0.1-alpha"

import os as _os
import sys as _sys

_VENDOR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '_vendor')
if _VENDOR not in _sys.path:
    _sys.path.insert(0, _VENDOR)       # ksocle figé (bibliothèque commune, kassette/_vendor/KSOCLE) : prioritaire
