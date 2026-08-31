import json
import re
from pathlib import Path

from ollama import embed
from sklearn.metrics.pairwise import cosine_similarity


ROOT_DIR = Path(__file__).resolve().parents[1]
INCIDENT_PATH = ROOT_DIR / "data" / "incident_229.json"
KNOWLEDGE_BASE_PATH = ROOT_DIR / "knowledge_base"
OUTPUT_PATH = ROOT_DIR / "outputs" / "retrieval_incident_229.json"

EMBEDDING_MODEL = "embeddinggemma"
TOP_K = 5


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def create_query(incident: dict) -> str:
    incident_data = incident["incident"]
    entities = incident["entities"]
    mitre = incident["mitre"]

    query_parts = [
        incident_data["title"],
        incident_data["analytic_rule"],
        incident_data["description"],
        f"Severity: {incident_data['severity']}",
        f"Status: {incident_data['status']}",
        f"Source IPs: {', '.join(entities['source_ips'])}",
        f"Destination IPs: {', '.join(entities['destination_ips'])}",
        f"MITRE tactics: {', '.join(mitre['tactics'])}",
        "Need rule explanation, investigation runbook, MITRE context, "
        "KQL queries, containment safeguards, and false-positive analysis."
    ]

    return "\n".join(query_parts)


def split_markdown(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    sections = re.split(r"(?m)(?=^##\s+)", text)

    chunks = []

    for index, section in enumerate(sections):
        content = section.strip()

        if len(content) < 40:
            continue

        heading_match = re.search(r"(?m)^##\s+(.+)$", content)

        if heading_match:
            heading = heading_match.group(1).strip()
        else:
            heading = "Document metadata and introduction"

        chunks.append(
            {
                "chunk_id": f"{path.stem}-{index}",
                "source": str(
                    path.relative_to(ROOT_DIR)
                ).replace("\\", "/"),
                "heading": heading,
                "content": content
            }
        )

    return chunks


def load_knowledge_chunks() -> list[dict]:
    chunks = []

    for path in sorted(KNOWLEDGE_BASE_PATH.rglob("*.md")):
        chunks.extend(split_markdown(path))

    return chunks


def main():
    incident = load_json(INCIDENT_PATH)
    query = create_query(incident)
    chunks = load_knowledge_chunks()

    if not chunks:
        raise RuntimeError("No knowledge-base chunks were found.")

    document_texts = [
        f"Source: {chunk['source']}\n"
        f"Section: {chunk['heading']}\n"
        f"{chunk['content']}"
        for chunk in chunks
    ]

    document_response = embed(
        model=EMBEDDING_MODEL,
        input=document_texts
    )

    query_response = embed(
        model=EMBEDDING_MODEL,
        input=query
    )

    document_embeddings = document_response.embeddings
    query_embedding = query_response.embeddings[0]

    scores = cosine_similarity(
        [query_embedding],
        document_embeddings
    )[0]

    ranked_results = sorted(
        zip(chunks, scores),
        key=lambda item: item[1],
        reverse=True
    )[:TOP_K]

    output = {
        "incident_number": incident["incident"]["incident_number"],
        "embedding_model": EMBEDDING_MODEL,
        "query": query,
        "retrieved_chunks": []
    }

    print("[PASS] Knowledge-base documents loaded.")
    print(f"[INFO] Total chunks: {len(chunks)}")
    print(f"[INFO] Retrieval query created for incident "
          f"{incident['incident']['incident_number']}.")
    print("[RESULT] Top retrieved context:")

    for rank, (chunk, score) in enumerate(ranked_results, start=1):
        result = {
            "rank": rank,
            "score": round(float(score), 6),
            "chunk_id": chunk["chunk_id"],
            "source": chunk["source"],
            "heading": chunk["heading"],
            "content": chunk["content"]
        }

        output["retrieved_chunks"].append(result)

        preview = " ".join(chunk["content"].split())[:180]

        print(
            f"  {rank}. score={score:.4f} | "
            f"{chunk['source']} | {chunk['heading']}"
        )
        print(f"     {preview}...")

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_PATH.open("w", encoding="utf-8") as file:
        json.dump(output, file, indent=2, ensure_ascii=False)

    retrieved_sources = {
        result["source"]
        for result in output["retrieved_chunks"]
    }

    required_categories = {
        "analytics_rules",
        "runbooks"
    }

    found_categories = {
        category
        for category in required_categories
        if any(
            f"knowledge_base/{category}/" in source
            for source in retrieved_sources
        )
    }

    if found_categories != required_categories:
        print(
            "[WARN] The top results did not include both the "
            "analytics rule and investigation runbook."
        )
    else:
        print(
            "[PASS] The top results include the analytics rule "
            "and investigation runbook."
        )

    print(f"[SAVED] {OUTPUT_PATH}")
    print("[READY] Retrieved context is ready for grounded AI analysis.")


if __name__ == "__main__":
    main()