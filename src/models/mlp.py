"""Task 3.4: MLP baseline, PyTorch CPU (Datasets & Models Spec §3.5).

k z-scored RFE features (reports/rfe-features.json) -> Dense 128 (ReLU) -> Dropout 0.2 -> Dense 128 (ReLU)
-> Dropout 0.2 -> Dense 6 (softmax). Adam (lr 1e-3), class-weighted cross-entropy (balanced, from the
training split), batch 256, up to 50 epochs, early stopping on validation macro-F1 with patience 5;
the best epoch's weights are kept. The scaler is fitted on the training split only.
Saved per RoQ view to models/mlp_<view>.pt (weights, scaler, features). Dev image only.

Usage (repo root): python -m src.models.mlp      # writes reports/mlp.json
"""
import json
import time

import numpy as np
import torch
from sklearn.utils.class_weight import compute_class_weight
from torch import nn

from src.labels.window_labels import CLASSES
from src.models.train import score, windows

HIDDEN, DROPOUT, LR, BATCH, EPOCHS, PATIENCE = 128, 0.2, 1e-3, 256, 50, 5


def net(k, n_classes=len(CLASSES)):
    """Logits; softmax is applied in predict_proba (CrossEntropyLoss takes logits)."""
    return nn.Sequential(nn.Linear(k, HIDDEN), nn.ReLU(), nn.Dropout(DROPOUT),
                         nn.Linear(HIDDEN, HIDDEN), nn.ReLU(), nn.Dropout(DROPOUT),
                         nn.Linear(HIDDEN, n_classes))


class MLP:
    def __init__(self, features, seed=0):
        self.features, self.seed = list(features), seed

    def _x(self, df):
        return torch.tensor((df[self.features].to_numpy(np.float32) - self.mean) / self.scale)

    def predict_proba(self, df):
        self.model.eval()
        with torch.no_grad():
            return torch.softmax(self.model(self._x(df)), 1).numpy()

    def fit(self, tr, y, va, y_va, log=print):
        torch.manual_seed(self.seed)
        X = tr[self.features].to_numpy(np.float32)
        self.mean, self.scale = X.mean(0), X.std(0)
        self.scale[self.scale == 0] = 1                       # constant feature: leave it at 0
        X, y = self._x(tr), torch.tensor(np.asarray(y))
        w, present = np.ones(len(CLASSES)), np.unique(y.numpy())
        w[present] = compute_class_weight("balanced", classes=present, y=y.numpy())
        self.model = net(len(self.features))
        opt = torch.optim.Adam(self.model.parameters(), lr=LR)
        loss = nn.CrossEntropyLoss(weight=torch.tensor(w, dtype=torch.float32))
        best, best_state, wait, self.history = -1, None, 0, []
        g = torch.Generator().manual_seed(self.seed)
        for epoch in range(EPOCHS):
            t = time.perf_counter()
            self.model.train()
            for i in torch.randperm(len(X), generator=g).split(BATCH):  # shuffles batches, not the split
                opt.zero_grad()
                loss(self.model(X[i]), y[i]).backward()
                opt.step()
            f1 = score(y_va, self.predict_proba(va))["macro_f1"]
            self.history.append(round(f1, 4))
            log(f"    epoch {epoch + 1:2d}: val macro-F1 {f1:.4f} ({time.perf_counter() - t:.0f} s)")
            if f1 > best:
                best, wait = f1, 0
                best_state = {k: v.clone() for k, v in self.model.state_dict().items()}
            else:
                wait += 1
                if wait >= PATIENCE:
                    break
        self.model.load_state_dict(best_state)
        self.best_epoch = int(np.argmax(self.history)) + 1
        return self

    def save(self, path):
        torch.save({"state": self.model.state_dict(), "mean": self.mean, "scale": self.scale,
                    "features": self.features, "classes": CLASSES}, path)

    @classmethod
    def load(cls, path):
        d = torch.load(path, weights_only=False)
        m = cls(d["features"])
        m.mean, m.scale = d["mean"], d["scale"]
        m.model = net(len(m.features), len(d["classes"]))
        m.model.load_state_dict(d["state"])
        return m


def main():
    torch.set_num_threads(4)
    with open("reports/rfe-features.json") as f:
        rfe = json.load(f)
    out = {}
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, va = df[df["split"] == "train"], df[df["split"] == "val"]
        feats = rfe[view]["features"]
        print(f"\n# {view}: k = {len(feats)}, train {len(tr):,}, val {len(va):,}", flush=True)
        t = time.perf_counter()
        m = MLP(feats).fit(tr, tr["y"], va, va["y"], log=lambda s: print(s, flush=True))
        secs = time.perf_counter() - t
        m.save(f"models/mlp_{view}.pt")
        res = {"features": feats, "best_epoch": m.best_epoch, "epochs_run": len(m.history), "train_s": round(secs),
               "history": m.history}
        old = va[~va["source"].str.startswith("scan")]                 # the validation windows of tasks 3.1-3.3
        for tag, d in (("val", va), ("val_without_scan", old)):
            s = score(d["y"], m.predict_proba(d))
            rec = s["per_class"].query("n > 0")["recall"].round(2).to_dict()
            print(f"  {tag}: macro-F1 {s['macro_f1']:.4f}, benign FPR {s['benign_fpr']:.4f}, recall {rec}", flush=True)
            res[tag] = {"macro_f1": round(s["macro_f1"], 4), "benign_fpr": round(s["benign_fpr"], 5), "recall": rec}
        print(f"  best epoch {m.best_epoch} of {len(m.history)}, {secs:.0f} s", flush=True)
        out[view] = res
    with open("reports/mlp.json", "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
