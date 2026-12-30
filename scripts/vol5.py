import sys
from volatility3.framework.layers import intel
STRUCT5 = [
    ("page map layer 5", 9, False),
    ("page map layer 4", 9, True),
    ("page directory pointer", 9, True),
    ("page directory", 9, True),
    ("page table", 9, False),
]
for cls in (intel.Intel32e, intel.LinuxIntel32e):
    cls._maxvirtaddr = 57
    cls._structure = STRUCT5
from volatility3.cli import main
sys.exit(main())
