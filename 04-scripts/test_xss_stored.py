import sys
from run_common_module import main as base_main

if __name__ == "__main__":
    sys.argv = [sys.argv[0], "--module", "xss_stored"] + sys.argv[1:]
    base_main()
