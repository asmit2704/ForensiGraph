from graph.neo4j_client import Neo4jClient


TECHNIQUES = {
    "T1059.001": {
        "name": "PowerShell",
        "description": "PowerShell command and scripting interpreter."
    }
}


def create_techniques():

    client = Neo4jClient()

    query = """
    MERGE (t:Technique {
        id: $technique_id
    })

    SET
        t.name = $name,
        t.description = $description
    """

    try:

        with client.driver.session() as session:

            for technique_id, data in TECHNIQUES.items():

                session.run(
                    query,
                    technique_id=technique_id,
                    name=data["name"],
                    description=data["description"]
                )

        print("MITRE techniques created.")

    finally:

        client.close()


if __name__ == "__main__":
    create_techniques()