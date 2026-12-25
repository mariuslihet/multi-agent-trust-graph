import sys
from pathlib import Path
root=Path(__file__).resolve().parent
sys.path[:0]=[str(root),str(root/'vendor')]
from trustgraph.__main__ import main
if __name__=='__main__':main()
