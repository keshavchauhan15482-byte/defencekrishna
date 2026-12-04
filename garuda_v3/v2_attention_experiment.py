"""Run V2 temporal attention on explicitly supplied archived graph campaigns."""
import argparse
import hashlib
import json
from pathlib import Path
import numpy as np
from .data import load_dataset, development_examples
from .v2_temporal_attention import compare_attention

def run(paths, manifest, epochs=12):
    datasets=[load_dataset(p) for p in paths]
    cadence={d["metadata"]["window_seconds"] for d in datasets}
    if len(cadence)!=1 or any(type(v) is not int or not 1<=v<=300 for v in cadence):
        raise ValueError("A single valid archived graph cadence is required")
    window_seconds=cadence.pop()
    splits,_=development_examples(datasets,manifest,history=8,horizon=4,stride=12,allow_unknown=True)
    prepared=[]
    for split in splits:
        xs,adjs,masks,targets=[],[],[],[]
        for source,start in split:
            d=datasets[source]
            stop=start+8
            mask=d["mask"][start:stop+4]
            if not mask.any(axis=1).all():
                continue
            future=d["x"][stop:stop+4]
            fm=mask[8:]
            targets.append((future*fm[...,None]).sum(axis=1)/fm.sum(axis=1,keepdims=True))
            xs.append(d["x"][start:stop])
            adjs.append(d["adj"][start:stop])
            masks.append(mask[:8])
        if not xs:
            raise ValueError("Insufficient fully observed sequences in split")
        prepared.append(tuple(np.asarray(a) for a in (xs,adjs,masks,targets)))
    result=compare_attention(*prepared,epochs=epochs)
    result.update(source_graph_sha256=[hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in paths],
                  manifest=manifest,split_examples=[len(p[0]) for p in prepared],
                  window_seconds=window_seconds,history_seconds=8*window_seconds,
                  horizons_seconds=[i*window_seconds for i in range(1,5)],
                  scope="archived state-only diagnostic; not fresh holdout or attack accuracy")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--graphs",nargs="+",required=True)
    p.add_argument("--manifest",required=True)
    p.add_argument("--output",required=True)
    p.add_argument("--epochs",type=int,default=12)
    a=p.parse_args()
    result=run(a.graphs,json.loads(Path(a.manifest).read_text()),a.epochs)
    Path(a.output).write_text(json.dumps(result,indent=2,allow_nan=False)+"\n")

if __name__=="__main__":
    main()
