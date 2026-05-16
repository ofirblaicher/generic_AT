from .ioc_extraction import extract_iocs
from .entity_extraction import extract_entities
from .reversinglabs import reversinglabs_lookup
from .firecrawl_tool import firecrawl_scrape, firecrawl_search

INVESTIGATION_TOOLS = [
    extract_iocs,
    extract_entities,
    reversinglabs_lookup,
    firecrawl_scrape,
    firecrawl_search,
]

__all__ = [
    "INVESTIGATION_TOOLS",
    "extract_iocs",
    "extract_entities",
    "reversinglabs_lookup",
    "firecrawl_scrape",
    "firecrawl_search",
]
