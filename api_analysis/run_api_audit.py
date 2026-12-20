from config import register_interrupt_handler
from api_discoverer import discover_apis
from api_spec_auditor import run_api_spec_audit
from docker_api_qa import run_docker_api_qa
from API_Fine_Tuning.build_dataset import build_balanced_dataset

if __name__ == "__main__":
    register_interrupt_handler()
    discovery_info = discover_apis()
    report_dir = run_api_spec_audit(discovery_info)
    run_docker_api_qa(report_dir)
    # Skip patch code generation prior to Stage 3 human review (human_review_sheet.csv) and build only the initial dataset
    build_balanced_dataset(generate_patches=False)
    print("\n[*] Next steps: run `python3 API_Fine_Tuning/human_review.py export` -> review CSV -> run `python3 API_Fine_Tuning/build_dataset.py`")
