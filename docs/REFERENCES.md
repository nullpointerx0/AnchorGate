# References

Grouped by how they relate to AnchorGate. Use these for related work (DOC-01) and for emulator realism (DATA-03). Check each entry's final venue and title before citing it in the paper.

## Threats (motivation, emulator design)

1. Microsoft Incident Response (DART). *SesameOp: novel backdoor uses OpenAI Assistants API for command and control.* Microsoft Security Blog, Nov 2025. Class A model.
2. CERT-UA. *LameHug / PROMPTSTEAL: malware using an LLM (Qwen via Hugging Face) to generate commands*, attributed to APT28. July 2025. Class B model.
3. Google Threat Intelligence Group (GTIG). *AI threat tracker* (PROMPTFLUX, PROMPTSTEAL). Nov 2025.
4. Janjusevic et al. Covert command-and-control through LLM agent / MCP traffic. arXiv:2511.15998, 2025. Class C model.

## Why current detection fails

5. M. A. Sohail. Beaconing detection fails on AI agent traffic (RITA scores 0.0 on agent traffic). 1st IEEE ICNP Workshop on NIPA, 2026. arXiv:2609.19091.
6. Active Countermeasures. *RITA: Real Intelligence Threat Analytics.* https://github.com/activecm/rita (baseline EV-01).
7. X. Hu et al. *BAYWATCH: Robust beaconing detection to identify infected hosts in large-scale enterprise networks.* IEEE/IFIP DSN 2016.

## Encrypted LLM / agent traffic analysis (closest prior work, used as attacks)

8. R. Weiss, D. Ayzenshteyn, G. Amit, Y. Mirsky. *What was your prompt? A remote keylogging attack on AI assistants.* USENIX Security 2024.
9. S. Alhazbi, A. Hussain, G. Oligeri, P. Papadimitratos. *LLMs have rhythm: fingerprinting large language models using inter-token times and network traffic analysis.* IEEE Open Journal of the Communications Society, vol. 6, 2025.
10. Zhang, Deng, Gu et al. *AgentPrint*: fingerprinting LLM agents from encrypted traffic (reported F1 0.866). arXiv:2510.07176, 2025.

## MCP and agent security (content/protocol-level defenses)

11. Zhan, Al Sadi, Li, Haddadi. *AegisMCP.* arXiv:2510.19462, 2025.
12. Zavrak. *MCPShield.* arXiv:2605.11053, 2026.
13. Anthropic et al. *Model Context Protocol specification.* https://modelcontextprotocol.io

## Encrypted traffic classification (methods)

14. X. Lin et al. *ET-BERT: a contextualized datagram representation with pre-training transformers for encrypted traffic classification.* WWW 2022.
15. H. Wang et al. *Amoeba: circumventing ML-supported network censorship via adversarial reinforcement learning.* ACM CoNEXT 2023. Learned-evader design for ladder step 4.

## ML building blocks

16. V. Vapnik, A. Vashist. *A new learning paradigm: learning using privileged information.* Neural Networks, 2009. The "learn from anchors" framing.
17. A. N. Angelopoulos, S. Bates. *A gentle introduction to conformal prediction and distribution-free uncertainty quantification.* arXiv:2107.07511.
18. F. T. Liu, K. M. Ting, Z.-H. Zhou. *Isolation forest.* IEEE ICDM 2008.
19. G. Ke et al. *LightGBM: a highly efficient gradient boosting decision tree.* NeurIPS 2017.
