import os

from dotenv import load_dotenv
from neo4j import GraphDatabase


load_dotenv()


class Neo4jClient:

    def __init__(self):
        self.uri = os.getenv("NEO4J_URI")
        self.username = os.getenv("NEO4J_USERNAME")
        self.password = os.getenv("NEO4J_PASSWORD")

        if not self.uri:
            raise ValueError("NEO4J_URI is not configured")

        if not self.username:
            raise ValueError("NEO4J_USERNAME is not configured")

        if not self.password:
            raise ValueError("NEO4J_PASSWORD is not configured")

        self.driver = GraphDatabase.driver(
            self.uri,
            auth=(self.username, self.password)
        )

    def verify_connection(self):
        with self.driver.session() as session:
            result = session.run("RETURN 1 AS status")
            return result.single()["status"] == 1

    def close(self):
        self.driver.close()


if __name__ == "__main__":

    client = Neo4jClient()

    try:
        if client.verify_connection():
            print("Neo4j connection successful.")
        else:
            print("Neo4j connection failed.")

    finally:
        client.close()