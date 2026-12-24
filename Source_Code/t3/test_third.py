import unittest
from third import decide,finite,linked,forwarded,Unknown,help_request,model,positional
from test_evidence import script
class Third(unittest.TestCase):
    def test_help(self):
        self.assertEqual(help_request(model(script()),'python a.py --help')[0],'V')
        with self.assertRaises(Unknown):help_request(model(script()),'python a.py --bad --help')
    def test_groups(self):
        self.assertEqual(len(list(finite('python a.py [--a x|y] [--b]'))),6)
        with self.assertRaises(Unknown):decide(script(),'python a.py --mode red [--bad]','',None)
    def test_link(self):
        s=script('from mod import D',',choices=list(D.keys())')
        for v,expected in [('red','V'),('blue','I')]:
            self.assertEqual(decide(s,'python a.py --mode '+v,'',lambda _: "D={'red': 1}")[0],expected)
        for body in [None,"D={'red':1}\nD.clear()","D={**unknown}"]:
            with self.assertRaises(Unknown):linked(s,lambda _:body)
    def test_positions(self):
        s="""import sys
def main():
    x=sys.argv[1] if len(sys.argv)>1 else 'x'
if __name__=='__main__':main()
"""
        self.assertEqual(positional(s,'python a.py y')[0],'V')
        for bad in [s.replace('>1','>2'),s+'print(sys.argv[2])']:
            with self.assertRaises(Unknown):positional(bad,'python a.py y')
    def test_wrapper(self):
        s="""import sys,subprocess
from pathlib import Path
def main():
    skill_dir=Path(__file__).parent.parent
    script_name=sys.argv[1]
    script_args=sys.argv[2:]
    script_path=skill_dir/'scripts'/script_name
    cmd=[str(venv_python),str(script_path)]+script_args
    subprocess.run(cmd)
if __name__=='__main__':main()
"""
        self.assertEqual(forwarded(s,'python a.py b.py --mode red')[0],'b.py')
        with self.assertRaises(Unknown):forwarded(s.replace('[2:]','[3:]'),'python a.py b.py')
        with self.assertRaises(Unknown):forwarded(s,'python a.py ../b.py')
