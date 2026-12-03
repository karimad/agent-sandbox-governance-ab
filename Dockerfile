ARG BASE_REGISTRY=registry.k8s.io
FROM ${BASE_REGISTRY}/agent-sandbox/python-runtime-sandbox:v1.0.2
# project-specific deps/tools can be layered in here as needed
USER root
RUN pip install --no-cache-dir boto3
USER 1000
