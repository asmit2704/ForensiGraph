from graph.neo4j_client import Neo4jClient


def get_timeline():

    client = Neo4jClient()

    query = """
    MATCH (p:Process)-[:GENERATED]->(e:Event)

    RETURN
        e.id AS event_id,
        e.timestamp AS timestamp,
        e.event_type AS event_type,
        p.name AS process,
        p.pid AS pid,
        p.command_line AS command,
        p.user AS user

    ORDER BY e.timestamp ASC
    """

    try:

        with client.driver.session() as session:

            results = session.run(query)

            print()
            print("========== FORENSIGRAPH TIMELINE ==========")

            for record in results:

                print(
                    f"{record['timestamp']} | "
                    f"{record['event_type']} | "
                    f"{record['process']} | "
                    f"PID={record['pid']} | "
                    f"{record['command']}"
                )

    finally:

        client.close()


if __name__ == "__main__":
    get_timeline()