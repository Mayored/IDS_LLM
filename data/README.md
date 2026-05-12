# Dataset

This directory is intentionally kept out of Git except for this note.

The experiment uses the public Kaggle dataset:

```text
https://www.kaggle.com/datasets/eliasdabbas/web-server-access-logs
```

Download it with Kaggle CLI:

```powershell
kaggle datasets download -d eliasdabbas/web-server-access-logs -p data --unzip
```

The framework expects the raw HTTP access log here:

```text
data/access.log
```

The Kaggle archive also contains `client_hostname.csv`; the current experiment uses only `access.log`.

Then generate the benchmark dataset:

```powershell
python -m comparison.cli generate-dataset --seed 42
```

The command creates:

```text
data/access_test.log
data/ground_truth.json
data/dataset_manifest.json
```

These files are generated runtime artifacts and are ignored by Git.
