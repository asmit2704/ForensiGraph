from graph.neo4j_client import Neo4jClient


def main():

    client = Neo4jClient()

    queries = {
        "hosts": """
            MATCH (n:Host)
            RETURN count(n) AS count
        """,

        "users": """
            MATCH (n:User)
            RETURN count(n) AS count
        """,

        "processes": """
            MATCH (n:Process)
            RETURN count(n) AS count
        """,

        "files": """
            MATCH (n:File)
            RETURN count(n) AS count
        """,

        "ips": """
            MATCH (n:IP)
            RETURN count(n) AS count
        """,

        "domains": """
            MATCH (n:Domain)
            RETURN count(n) AS count
        """,

        "events": """
            MATCH (n:Event)
            RETURN count(n) AS count
        """,

        "techniques": """
            MATCH (n:Technique)
            RETURN count(n) AS count
        """
    }

    try:

        with client.driver.session() as session:

            print()
            print("========== FORENSIGRAPH INVESTIGATION ==========")

            for name, query in queries.items():

                result = session.run(query)
                count = result.single()["count"]

                print(f"{name.upper():12} : {count}")

    finally:

        client.close()


if __name__ == "__main__":
    main()