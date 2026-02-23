import os
import pandas as pd

BENIGN_DIR = "data/benign"
MALICIOUS_DIR = "data/malicious"
OUTPUT_CSV = "data/dataset.csv"

def load_files(folder_path, label):
    rows = []
    for filename in os.listdir(folder_path):
        file_path = os.path.join(folder_path, filename)
        if not os.path.isfile(file_path):
            continue
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                code = f.read()
            if code.strip():
                rows.append({"code": code, "label": label})
        except Exception as e:
            print(f"Error reading {file_path}: {e}")
    return rows

def main():
    os.makedirs("data", exist_ok=True)

    benign_rows = load_files(BENIGN_DIR, "benign")
    malicious_rows = load_files(MALICIOUS_DIR, "malicious")

    all_rows = benign_rows + malicious_rows

    if not all_rows:
        print("No data found. Add files to data/benign and data/malicious.")
        return

    df = pd.DataFrame(all_rows)
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"Dataset created with {len(df)} rows at {OUTPUT_CSV}")

if __name__ == "__main__":
    main()
