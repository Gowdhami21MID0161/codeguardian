"""Azure AI Search index definition for the knowledge base (spec 4.6 recommended fields)."""

from __future__ import annotations

from azure.search.documents.indexes.models import (
    HnswAlgorithmConfiguration,
    SearchableField,
    SearchField,
    SearchFieldDataType,
    SearchIndex,
    SimpleField,
    VectorSearch,
    VectorSearchProfile,
)

VECTOR_PROFILE = "kb-vector-profile"
HNSW = "kb-hnsw"


def build_index(name: str, dimensions: int) -> SearchIndex:
    string = SearchFieldDataType.String
    fields = [
        SimpleField(name="id", type=string, key=True),
        SearchableField(name="content", type=string, analyzer_name="en.microsoft"),
        SearchField(
            name="content_vector",
            type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
            searchable=True,
            vector_search_dimensions=dimensions,
            vector_search_profile_name=VECTOR_PROFILE,
        ),
        SearchableField(name="title", type=string),
        SimpleField(name="source", type=string, filterable=True, facetable=True),
        SimpleField(name="url", type=string),
        SimpleField(name="topic", type=string, filterable=True, facetable=True),
        SimpleField(name="language", type=string, filterable=True, facetable=True),
        SearchField(
            name="cwe_id", type=SearchFieldDataType.Collection(string), filterable=True, facetable=True
        ),
        SimpleField(name="owasp_id", type=string, filterable=True, facetable=True),
        SimpleField(name="rule_id", type=string, filterable=True),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
    ]
    vector_search = VectorSearch(
        algorithms=[HnswAlgorithmConfiguration(name=HNSW)],
        profiles=[VectorSearchProfile(name=VECTOR_PROFILE, algorithm_configuration_name=HNSW)],
    )
    return SearchIndex(name=name, fields=fields, vector_search=vector_search)
