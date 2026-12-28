"""Optional live Neo4j smoke test. Set RUN_NEO4J_INTEGRATION=1 to enable."""
import os
import unittest


@unittest.skipUnless(os.getenv("RUN_NEO4J_INTEGRATION") == "1", "set RUN_NEO4J_INTEGRATION=1 to run live Neo4j test")
class GraphRetrieverIntegrationTests(unittest.TestCase):
    def test_stats_returns_nonnegative_counts(self):
        from rag.graph_retriever import GraphRetriever
        retriever = GraphRetriever()
        try:
            stats = retriever.stats()
            self.assertGreaterEqual(stats["nodes"], 0)
            self.assertGreaterEqual(stats["relationships"], 0)
        finally:
            retriever.close()


if __name__ == "__main__":
    unittest.main()
