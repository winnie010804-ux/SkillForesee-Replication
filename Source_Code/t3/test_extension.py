import unittest
from extended import build,check,tokens,Unknown
from crosscheck import test
from evaluate import extend

root="""import argparse
def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(required=True)
    s = sub.add_parser("report")
    s.add_argument("--limit", type=int, required=True)
    s.add_argument("--fmt", choices=["csv","json"])
    s.add_argument("files", nargs="+")
    args = p.parse_args()
"""
class ExtensionTests(unittest.TestCase):
    def test_subcommands(self):
        p=build(root)
        for args,state in [('report --limit 3 a b','V'),('report a','I'),('report --limit x a','I'),('report --limit 3','I'),('report --limit 3 --fmt xml a','I'),('report --limit 3 --fmt csv a','V'),('report --limit 3 a --extra','I'),('missing','I')]:
            with self.subTest(args=args):
                self.assertEqual(check(p,args.split())[0],state)
                self.assertEqual(test(p,args.split()),state)
    def test_mutex(self):
        p=build("""import argparse
p=argparse.ArgumentParser()
g=p.add_mutually_exclusive_group(required=True)
g.add_argument('--yes', action='store_true')
g.add_argument('--no', action='store_true')
x=p.parse_args()
""")
        for args,state in [(['--yes'],'V'),(['--no'],'V'),(['--yes','--no'],'I'),([],'I')]:
            self.assertEqual(test(p,args),state)
            self.assertEqual(check(p,args)[0],state)
    def test_dynamic(self):
        for alt in [root.replace('type=int','type=dynamic'),root.replace('p.parse_args()','p.parse_known_args()'),root.replace('s.add_argument("files", nargs="+")','if flag: s.add_argument("files")')]:
            with self.assertRaises(Unknown):build(alt)
    def test_template(self):
        for tail in ['<NAME>','[--opt]','...','a | b','"$VAR"','$(other)']:
            with self.assertRaises(Unknown):tokens('python scripts/example.py '+tail)
    def test_abstain(self):
        self.assertEqual(extend(root,'python scripts/example.py report a','示例已省略全局参数')[0],'U')
        self.assertEqual(extend(None,'python scripts/example.py','')[0],'U')
