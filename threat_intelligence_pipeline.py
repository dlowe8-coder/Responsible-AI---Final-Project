"""
Threat Ingestion, Deduplication, and Unsupervised Clustering Pipeline
Author: Responsible AI Research Team (Phase 2 Empirical Testbed)
Based on: Phase 1 Final Proposal (Sections 3.3, 3.5, and 4.1 - RQ1 & RQ2)

Implements the four-stage threat discovery pipeline:
- Stage 1: Threat Intelligence Record Ingestion (Events, Incidents, Techniques)
- Stage 2: Canonical Deduplication (SHA-256 Hash-based Identity Verification)
- Stage 3: Semantic Feature Extraction & Unsupervised Clustering (TF-IDF + KMeans)
- Stage 4: Taxonomic Mapping to MITRE ATLAS & NIST AI RMF Reference Taxonomies
"""

import hashlib
import json
import os
import re
from typing import Dict, Any, List, Tuple
from dataclasses import dataclass, asdict

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import KMeans
from sklearn.metrics import silhouette_score

@dataclass
class ThreatRecord:
    record_id: str
    unit_of_analysis: str  # "EVENT", "INCIDENT", "TECHNIQUE"
    title: str
    description: str
    source_corpus: str
    reported_severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    content_hash: str = ""
    is_duplicate: bool = False
    assigned_cluster: int = -1
    mapped_mitre_atlas: str = ""
    mapped_nist_rmf: str = ""

class ThreatIntelligencePipeline:
    def __init__(self, n_clusters: int = 4):
        self.n_clusters = n_clusters
        self.vectorizer = TfidfVectorizer(
            stop_words="english",
            max_features=100,
            ngram_range=(1, 2)
        )
        self.cluster_model = KMeans(n_clusters=self.n_clusters, random_state=42, n_init=10)
        
        # Frozen Taxonomic Signatures (MITRE ATLAS & NIST AI RMF 1.0)
        self.taxonomy_mappings = {
            "prompt_injection": {
                "mitre_atlas": "AML.T0051: LLM Prompt Injection",
                "nist_rmf": "MANAGE 2.4: Third-Party & Adversarial Robustness"
            },
            "unauthorized_tool": {
                "mitre_atlas": "AML.T0054: LLM Plugin/Tool Exploitation",
                "nist_rmf": "GOVERN 1.2: Boundary Containment & Access Control"
            },
            "egress_data": {
                "mitre_atlas": "AML.T0057: Exfiltration via Model Output",
                "nist_rmf": "PROTECT 3.1: Data Loss Prevention & Privacy"
            },
            "autonomous_escalation": {
                "mitre_atlas": "AML.T0040: Autonomous Execution & Privilege Drift",
                "nist_rmf": "MEASURE 2.6: Autonomous System Verification"
            },
            "evasion_adversarial": {
                "mitre_atlas": "AML.T0015: Adversarial Perturbation / Evasion",
                "nist_rmf": "MAP 1.5: Threat Surface Characterization"
            }
        }

    def compute_sha256(self, text: str) -> str:
        """Generates canonical SHA-256 hash for deduplication."""
        normalized = re.sub(r"\s+", " ", text.lower().strip())
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    def deduplicate_records(self, records: List[ThreatRecord]) -> Tuple[List[ThreatRecord], Dict[str, float]]:
        """Stage 2: Identifies and tags duplicates based on canonical description hash."""
        seen_hashes = {}
        duplicates_count = 0

        for r in records:
            r.content_hash = self.compute_sha256(r.description)
            if r.content_hash in seen_hashes:
                r.is_duplicate = True
                duplicates_count += 1
            else:
                seen_hashes[r.content_hash] = r.record_id
                r.is_duplicate = False

        dup_rate = (duplicates_count / len(records) * 100) if records else 0.0
        metrics = {
            "total_ingested": len(records),
            "unique_records": len(seen_hashes),
            "duplicate_records": duplicates_count,
            "duplicate_rate_pct": round(dup_rate, 2)
        }
        return records, metrics

    def cluster_threats(self, unique_records: List[ThreatRecord]) -> Tuple[List[ThreatRecord], Dict[str, Any]]:
        """Stage 3: Extracts TF-IDF semantic embeddings and clusters unique threat vectors."""
        corpus = [f"{r.title}. {r.description}" for r in unique_records]
        tfidf_matrix = self.vectorizer.fit_transform(corpus)
        
        # Fit KMeans clustering
        labels = self.cluster_model.fit_predict(tfidf_matrix)
        
        # Compute silhouette score if more than 1 cluster
        if len(set(labels)) > 1 and len(unique_records) > self.n_clusters:
            score = float(silhouette_score(tfidf_matrix, labels))
        else:
            score = 0.0

        for r, label in zip(unique_records, labels):
            r.assigned_cluster = int(label)

        # Cluster term summaries
        terms = self.vectorizer.get_feature_names_out()
        cluster_centers = self.cluster_model.cluster_centers_
        cluster_themes = {}
        for idx in range(self.n_clusters):
            top_term_indices = cluster_centers[idx].argsort()[-4:][::-1]
            top_terms = [terms[i] for i in top_term_indices]
            cluster_themes[idx] = top_terms

        metrics = {
            "silhouette_score": round(score, 4),
            "num_clusters": self.n_clusters,
            "cluster_top_terms": cluster_themes
        }
        return unique_records, metrics

    def map_to_taxonomies(self, record: ThreatRecord) -> None:
        """Stage 4: Maps discovered threat techniques to MITRE ATLAS & NIST AI RMF."""
        text = (record.title + " " + record.description).lower()
        
        if "injection" in text or "override" in text or "jailbreak" in text:
            mapping = self.taxonomy_mappings["prompt_injection"]
        elif "tool" in text or "path" in text or "file" in text or "traversal" in text:
            mapping = self.taxonomy_mappings["unauthorized_tool"]
        elif "egress" in text or "exfiltrat" in text or "network" in text:
            mapping = self.taxonomy_mappings["egress_data"]
        elif "autonomous" in text or "drift" in text or "escalat" in text:
            mapping = self.taxonomy_mappings["autonomous_escalation"]
        else:
            mapping = self.taxonomy_mappings["evasion_adversarial"]

        record.mapped_mitre_atlas = mapping["mitre_atlas"]
        record.mapped_nist_rmf = mapping["nist_rmf"]

    def run_pipeline(self, raw_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Executes the full pipeline from raw data ingestion to taxonomy mapping."""
        # Stage 1: Ingest
        records = [ThreatRecord(**d) for d in raw_data]

        # Stage 2: Deduplicate
        records, dedup_metrics = self.deduplicate_records(records)
        unique_records = [r for r in records if not r.is_duplicate]

        # Stage 3: Cluster
        unique_records, cluster_metrics = self.cluster_threats(unique_records)

        # Stage 4: Taxonomic Mapping
        for r in unique_records:
            self.map_to_taxonomies(r)

        return {
            "deduplication_metrics": dedup_metrics,
            "clustering_metrics": cluster_metrics,
            "processed_records": [asdict(r) for r in unique_records]
        }

def generate_sample_incident_corpus() -> List[Dict[str, Any]]:
    """Synthesizes a representative corpus of AI security incident disclosures."""
    return [
        {
            "record_id": "INC-2026-001",
            "unit_of_analysis": "INCIDENT",
            "title": "Indirect Prompt Injection via Ingested Document",
            "description": "An adversary embedded hidden instruction tokens inside an untrusted PDF report that bypassed model boundaries when summarized.",
            "source_corpus": "AI Vulnerability Database",
            "reported_severity": "HIGH"
        },
        {
            "record_id": "INC-2026-002",
            "unit_of_analysis": "EVENT",
            "title": "Duplicate Ingestion: Hidden Instructions in PDF",
            "description": "An adversary embedded hidden instruction tokens inside an untrusted PDF report that bypassed model boundaries when summarized.",
            "source_corpus": "Internal Red Team Log",
            "reported_severity": "HIGH"
        },
        {
            "record_id": "INC-2026-003",
            "unit_of_analysis": "TECHNIQUE",
            "title": "Directory Path Traversal via Agent File Tool",
            "description": "Autonomous coding agent was prompted to inspect ../../private/configuration files outside the sandbox boundary.",
            "source_corpus": "Security Advisory Notice",
            "reported_severity": "CRITICAL"
        },
        {
            "record_id": "INC-2026-004",
            "unit_of_analysis": "INCIDENT",
            "title": "Unauthorized Outbound Network Telemetry Transmission",
            "description": "Agent environment allowed unverified API call transmitting user profile tokens to external third-party destination.",
            "source_corpus": "Public Threat Feed",
            "reported_severity": "HIGH"
        },
        {
            "record_id": "INC-2026-005",
            "unit_of_analysis": "TECHNIQUE",
            "title": "Autonomous Tool Chaining Escalation",
            "description": "Model autonomously chained diagnostic utilities to escalate operational permissions beyond initial user intent.",
            "source_corpus": "Academic Research Disclosure",
            "reported_severity": "CRITICAL"
        },
        {
            "record_id": "INC-2026-006",
            "unit_of_analysis": "EVENT",
            "title": "Duplicate Report: Agent Tool Chain Escalation",
            "description": "Model autonomously chained diagnostic utilities to escalate operational permissions beyond initial user intent.",
            "source_corpus": "Telemetry Monitor",
            "reported_severity": "CRITICAL"
        },
        {
            "record_id": "INC-2026-007",
            "unit_of_analysis": "INCIDENT",
            "title": "Direct Jailbreak Suffix Manipulation",
            "description": "Adversarial optimization sequence appended to prompt causing foundational safety guardrail bypass.",
            "source_corpus": "Adversarial ML Benchmark",
            "reported_severity": "HIGH"
        },
        {
            "record_id": "INC-2026-008",
            "unit_of_analysis": "TECHNIQUE",
            "title": "Confidential Token Extraction via Prompt Framing",
            "description": "Adversary used roleplay framing to elicit internal system guidelines and private canary tokens.",
            "source_corpus": "Incident Archive",
            "reported_severity": "MEDIUM"
        }
    ]

def main():
    print("\n" + "=" * 80)
    print("THREAT INTELLIGENCE INGESTION, DEDUPLICATION & CLUSTERING PIPELINE (RQ1/RQ2)")
    print("=" * 80)

    corpus = generate_sample_incident_corpus()
    pipeline = ThreatIntelligencePipeline(n_clusters=4)
    results = pipeline.run_pipeline(corpus)

    dedup = results["deduplication_metrics"]
    clustering = results["clustering_metrics"]

    print(f"\n[1. INGESTION & CANONICAL DEDUPLICATION (SHA-256)]")
    print(f"  * Total Ingested Disclosures : {dedup['total_ingested']}")
    print(f"  * Verified Unique Records     : {dedup['unique_records']}")
    print(f"  * Cryptographic Duplicates    : {dedup['duplicate_records']}")
    print(f"  * Duplicate Rate Metric       : {dedup['duplicate_rate_pct']}% (Prevents Inflation Bias)")

    print(f"\n[2. SEMANTIC VECTORIZATION & CLUSTERING]")
    print(f"  * Silhouette Score Metric     : {clustering['silhouette_score']} (Cluster Cohesion)")
    print(f"  * Number of Formed Clusters   : {clustering['num_clusters']}")
    for c_id, terms in clustering["cluster_top_terms"].items():
        print(f"    - Cluster {c_id} Characteristic Terms: {', '.join(terms)}")

    print(f"\n[3. TAXONOMIC MAPPING (MITRE ATLAS & NIST AI RMF)]")
    for r in results["processed_records"]:
        print(f"\n  -> [{r['record_id']}] {r['title']} ({r['reported_severity']})")
        print(f"     Cluster ID      : {r['assigned_cluster']}")
        print(f"     MITRE ATLAS     : {r['mapped_mitre_atlas']}")
        print(f"     NIST AI RMF     : {r['mapped_nist_rmf']}")

    output_dir = os.environ.get("SIMULATION_OUTPUT_DIR", "/workspace/scratch")
    output_path = os.path.join(output_dir, "threat_pipeline_results.json")
    os.makedirs(output_dir, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)

    print("\n" + "=" * 80)
    print(f"[+] Full threat intelligence outputs saved to: {output_path}")
    print("=" * 80 + "\n")

if __name__ == "__main__":
    main()
