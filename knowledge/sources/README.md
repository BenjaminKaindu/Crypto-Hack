# Crypto Exploitation Knowledge Base

Add documents here for RAG matching. When Nuclei finds a potential vulnerability,
the agent searches this knowledge base for similar past crypto exploitations.

## Supported Formats

- `.md` (Markdown)
- `.txt` (Plain text)
- `.json` (Structured data - will be indexed as text)

## What to Add

- CVE writeups and analyses
- GitHub repo READMEs from known exploits (copy content or use a scraper)
- Blog posts about DeFi hacks, drainer exploits, phishing infrastructure
- Security researcher reports
- Post-mortems from compromised protocols

## Example Entry

```markdown
# Ronin Bridge Exploit (2022)

The Ronin validator nodes were compromised. Attackers gained control of 5/9 validators,
allowing them to forge withdrawal signatures. $625M was drained.

**Vectors**: Compromised private keys, validator infrastructure
**Related**: Bridge security, multi-sig thresholds
```

After adding files, run `rag.index()` (or the index endpoint) to rebuild the embeddings.
