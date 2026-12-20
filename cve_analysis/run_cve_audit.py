from config import register_interrupt_handler
from static_auditor import run_static_audit
from docker_qa import run_docker_qa_pipeline

if __name__ == "__main__":
    register_interrupt_handler()
    analyzed_dir = run_static_audit()
    run_docker_qa_pipeline(analyzed_dir)

