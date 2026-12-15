"""Builds the search index: read docs, chunk them, embed chunks, save with access labels."""
import json
from pathlib import Path

import numpy as np
from pypdf import PdfReader

from model_client import embed_texts

DOCS_DIR = Path("docs")
INDEX_DIR = Path("index")
CHUNK_SIZE = 800      # characters per chunk
CHUNK_OVERLAP = 100   # characters shared between neighboring chunks


def read_text(path):
    """Return the plain text of a PDF or text file."""
    if path.suffix == ".pdf":
        reader = PdfReader(path)
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    return path.read_text(encoding="utf-8")


def chunk_text(text, size=CHUNK_SIZE, overlap=CHUNK_OVERLAP):
    """Split text into overlapping chunks."""
    chunks = []
    start = 0
    while start < len(text):
        chunk = text[start:start + size].strip()
        if chunk:
            chunks.append(chunk)
        start += size - overlap
    return chunks


def main():
    labels = json.loads((DOCS_DIR / "manifest.json").read_text())

    records = []
    for filename, access in labels.items():
        path = DOCS_DIR / filename
        if not path.exists():
            print(f"Skipping missing file: {filename}")
            continue
        for i, chunk in enumerate(chunk_text(read_text(path))):
            records.append({
                "id": f"{filename}#{i}",
                "source": filename,
                "access": access,
                "text": chunk,
            })
    print(f"Created {len(records)} chunks from {len(labels)} documents")

    vectors = embed_texts([r["text"] for r in records], input_type="document")
    vectors = vectors / np.linalg.norm(vectors, axis=1, keepdims=True)  # unit length, so dot product = cosine similarity

    INDEX_DIR.mkdir(exist_ok=True)
    np.save(INDEX_DIR / "vectors.npy", vectors)
    (INDEX_DIR / "chunks.json").write_text(json.dumps(records, indent=2))
    print(f"Saved {len(vectors)} vectors ({vectors.shape[1]} dimensions) to {INDEX_DIR}/")


if __name__ == "__main__":
    main()