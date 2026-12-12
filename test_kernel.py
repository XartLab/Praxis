import unittest,tempfile,subprocess
from pathlib import Path
from kernel import discover,execute,package,load,put,rules
class Tests(unittest.TestCase):
    def test_cycle_and_branch(self):
        ops={'C':(['A','B'],None),'B':(['A'],None),'X':(['Y'],None),'Y':(['X'],None)}
        self.assertEqual(discover(['A'],ops),['B','C'])
        self.assertEqual(discover([],ops),[])
    def test_duplicate(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'x.px').write_text('B <- A by x.py\nB <- C by y.py')
            with self.assertRaises(ValueError):rules([p])
    def test_scope(self):
        xs=[package(k,k,{'a':1},'seed',{}) for k in 'AB']
        with self.assertRaises(ValueError):execute(None,xs,{})
    def test_replay_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            seed=package('Replay323.v1','x',{'tests':[]},'seed',{})
            with self.assertRaises(subprocess.CalledProcessError):
                execute(Path(d),[seed],rules([Path(__file__).parent/'produce']))
            self.assertEqual(len(list(Path(d).glob('*.json'))),1)
    def test_immutable(self):
        with tempfile.TemporaryDirectory() as d:
            s=package('A','x',{'a':1},'seed',{})
            p=put(Path(d),s)
            self.assertEqual(load(p),s)
            p.write_bytes(p.read_bytes().replace(b'"a":1',b'"a":2'))
            with self.assertRaises(ValueError):load(p)
            with self.assertRaises(ValueError):put(Path(d),s)
if __name__=='__main__':unittest.main()
