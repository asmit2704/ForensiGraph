from graph.neo4j_client import Neo4jClient


def find_attack_paths():

    client = Neo4jClient()

    query = """
    MATCH path =
        (u:User)-[:EXECUTED]->(p:Process)
        -[:SPAWNS*0..5]->(child:Process)

    RETURN path
    LIMIT 50
    """

    try:

        with client.driver.session() as session:

            results = session.run(query)

            print()
            print("========== ATTACK PATHS ==========")

            for record in results:

                path = record["path"]

                print(path)

    finally:

        client.close()


if __name__ == "__main__":
    find_attack_paths()