import csv

from graph.neo4j_client import Neo4jClient


OUTPUT_FILE = "data/normalized/scenario_001_timeline.csv"


def export_timeline():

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

            records = session.run(query)

            with open(
                OUTPUT_FILE,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.writer(file)

                writer.writerow([
                    "event_id",
                    "timestamp",
                    "event_type",
                    "process",
                    "pid",
                    "command",
                    "user"
                ])

                for record in records:

                    writer.writerow([
                        record["event_id"],
                        record["timestamp"],
                        record["event_type"],
                        record["process"],
                        record["pid"],
                        record["command"],
                        record["user"]
                    ])

        print(
            f"Timeline written to {OUTPUT_FILE}"
        )

    finally:

        client.close()


if __name__ == "__main__":
    export_timeline()