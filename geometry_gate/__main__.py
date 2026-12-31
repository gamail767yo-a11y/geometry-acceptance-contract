"""Offline selected benign decorative static GLB fixture checks."""
import argparse
import json
from .fixtures import SCENARIOS
from .selection import export_fixture,SelectionError
from .coordinator import demo,verify,IntegrationError

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    commands=p.add_subparsers(dest="command",required=True)
    d=commands.add_parser("demo",help="run original benign decorative synthetic fixture")
    d.add_argument("--scenario",choices=SCENARIOS,default="unchanged")
    d.add_argument("--receipt-mode",choices=("current","missing_receipt","stale"),default="current",
                   help="explicit virtual receipt evidence demonstration, not real clock freshness")
    f=commands.add_parser("fixture",help="export own benign fixture GLBs and exact predeclared contract to fresh folder")
    f.add_argument("--scenario",choices=SCENARIOS,default="unchanged")
    f.add_argument("--output",required=True)
    v=commands.add_parser("verify",help="verify explicit SHA-pinned local decorative fixture selection")
    v.add_argument("--contract",required=True)
    v.add_argument("--contract-sha256",required=True)
    v.add_argument("--baseline",required=True)
    v.add_argument("--candidate",required=True)
    args=p.parse_args(argv)
    try:
        if args.command=="demo":r=demo(args.scenario,receipt_mode=args.receipt_mode)
        elif args.command=="fixture":r=export_fixture(args.scenario,args.output)
        else:r=verify(args.contract,args.contract_sha256,args.baseline,args.candidate)
    except (SelectionError,IntegrationError) as e:
        print(json.dumps({"schema":"geometry-gate.selection-hold.v1","mode":"offline_fixture","verdict":"HOLD",
                          "authorized":False,"certified":False,"reason":str(e)},sort_keys=True))
        return 2
    except (ImportError,ValueError,TypeError,AttributeError,KeyError,OSError,OverflowError,RecursionError):
        # Exact component failure is not a measured green or a leaked path/ID.
        print(json.dumps({"schema":"geometry-gate.selection-hold.v1","mode":"offline_fixture","verdict":"HOLD",
                          "authorized":False,"certified":False,"reason":"selected_evidence_unavailable"},sort_keys=True))
        return 2
    print(json.dumps(r,sort_keys=True,indent=2,allow_nan=False));return 0

if __name__=="__main__":raise SystemExit(main())
