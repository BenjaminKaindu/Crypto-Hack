#!/usr/bin/env python3
"""Index knowledge sources for RAG. Run by the agent or manually."""

import sys

# Add project root
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))

from src.knowledge.rag import RAGEngine

def main():
    rag = RAGEngine()
    n = rag.index()
    print(f"Indexed {n} chunks from knowledge/sources/")

if __name__ == "__main__":
    main()
