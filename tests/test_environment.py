import sys
import pandas
import pydantic
import networkx
import neo4j


def test_environment():

    print("====================================")
    print("ForensiGraph Environment")
    print("====================================")

    print("Python:", sys.version)
    print("Pandas:", pandas.__version__)
    print("Pydantic:", pydantic.__version__)
    print("NetworkX:", networkx.__version__)
    print("Neo4j Driver:", neo4j.__version__)

    print("====================================")
    print("Environment OK")
    print("====================================")


if __name__ == "__main__":
    test_environment()