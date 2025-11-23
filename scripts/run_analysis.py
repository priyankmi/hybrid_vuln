#!/usr/bin/env python3
"""
Main entry point for the hybrid SAST pipeline.
"""
import sys
import argparse
from pathlib import Path
import logging

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.core.config import Config
from src.core.aggregator import Aggregator
from src.core.cwe_database import CWEDatabase
from src.scanners import CodeQLScanner, SonarQubeScanner, SemgrepScanner
from src.context.code_extractor import CodeExtractor
from src.context.dataflow_tracer import DataflowTracer
from src.llm.triage_engine import TriageEngine
from src.llm.cwe_refiner import CWERefiner
from src.llm.llm_client import LLMClient
from src.reporting.csv_generator import CSVGenerator
from src.reporting.html_reporter import HTMLReporter
from src.reporting.metrics_calculator import MetricsCalculator


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    """Main analysis pipeline."""
    parser = argparse.ArgumentParser(
        description="Hybrid SAST + LLM Vulnerability Analysis Platform"
    )
    parser.add_argument(
        "source_path",
        type=Path,
        help="Path to source code directory"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("./reports"),
        help="Output directory for reports (default: ./reports)"
    )
    parser.add_argument(
        "--skip-llm",
        action="store_true",
        help="Skip LLM triage (faster but less accurate)"
    )
    parser.add_argument(
        "--skip-codeql",
        action="store_true",
        help="Skip CodeQL scanning"
    )
    parser.add_argument(
        "--skip-sonarqube",
        action="store_true",
        help="Skip SonarQube scanning"
    )
    parser.add_argument(
        "--skip-semgrep",
        action="store_true",
        help="Skip Semgrep scanning"
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="Configuration directory (default: ./configs)"
    )
    
    args = parser.parse_args()
    
    # Validate source path
    if not args.source_path.exists():
        logger.error(f"Source path does not exist: {args.source_path}")
        sys.exit(1)
    
    # Initialize configuration
    config = Config(args.config_dir)
    
    # Create output directory
    args.output_dir.mkdir(parents=True, exist_ok=True)
    
    logger.info("Starting hybrid SAST analysis pipeline...")
    logger.info(f"Source: {args.source_path}")
    logger.info(f"Output: {args.output_dir}")
    
    # Stage 1: SAST Scanning
    logger.info("=" * 60)
    logger.info("STAGE 1: SAST SCANNING")
    logger.info("=" * 60)
    
    scan_results = []
    
    if not args.skip_codeql:
        logger.info("Running CodeQL scan...")
        codeql_scanner = CodeQLScanner(config, args.source_path)
        if codeql_scanner.is_available():
            result = codeql_scanner.scan()
            scan_results.append(result)
            logger.info(f"CodeQL found {len(result.vulnerabilities)} vulnerabilities")
        else:
            logger.warning("CodeQL is not available, skipping...")
    
    if not args.skip_sonarqube:
        logger.info("Running SonarQube scan...")
        sonarqube_scanner = SonarQubeScanner(config, args.source_path)
        if sonarqube_scanner.is_available():
            result = sonarqube_scanner.scan()
            scan_results.append(result)
            logger.info(f"SonarQube found {len(result.vulnerabilities)} vulnerabilities")
        else:
            logger.warning("SonarQube is not available, skipping...")
    
    if not args.skip_semgrep:
        logger.info("Running Semgrep scan...")
        semgrep_scanner = SemgrepScanner(config, args.source_path)
        if semgrep_scanner.is_available():
            result = semgrep_scanner.scan()
            scan_results.append(result)
            logger.info(f"Semgrep found {len(result.vulnerabilities)} vulnerabilities")
        else:
            logger.warning("Semgrep is not available, skipping...")
    
    if not scan_results:
        logger.error("No scanners available. Please install at least one SAST tool.")
        sys.exit(1)
    
    # Stage 2: Results Aggregation
    logger.info("=" * 60)
    logger.info("STAGE 2: RESULTS AGGREGATION")
    logger.info("=" * 60)
    
    aggregator = Aggregator()
    aggregated_results = aggregator.aggregate(scan_results)
    
    logger.info(f"Total raw findings: {aggregated_results.total_findings}")
    logger.info(f"Unique vulnerabilities: {len(aggregated_results.unique_vulnerabilities)}")
    logger.info(f"Tool coverage: {aggregated_results.tool_coverage}")
    
    # Stage 3: Context Extraction
    logger.info("=" * 60)
    logger.info("STAGE 3: CONTEXT EXTRACTION")
    logger.info("=" * 60)
    
    code_extractor = CodeExtractor(config, args.source_path)
    dataflow_tracer = DataflowTracer(args.source_path)
    
    vulnerabilities = aggregated_results.unique_vulnerabilities
    for i, vuln in enumerate(vulnerabilities):
        if (i + 1) % 10 == 0:
            logger.info(f"Extracting context for vulnerability {i + 1}/{len(vulnerabilities)}")
        
        vuln = code_extractor.extract_context(vuln)
        vuln.dataflow_path = dataflow_tracer.trace_dataflow(vuln)
    
    logger.info(f"Extracted context for {len(vulnerabilities)} vulnerabilities")
    
    # Stage 4: LLM Triage & CWE Refinement
    if not args.skip_llm:
        logger.info("=" * 60)
        logger.info("STAGE 4: LLM TRIAGE & CWE REFINEMENT")
        logger.info("=" * 60)
        
        cwe_database = CWEDatabase()
        llm_client = LLMClient(config)
        triage_engine = TriageEngine(config)
        cwe_refiner = CWERefiner(cwe_database, llm_client)
        
        logger.info("Running LLM triage...")
        vulnerabilities = triage_engine.triage(vulnerabilities)
        
        logger.info("Refining CWE classifications...")
        for vuln in vulnerabilities:
            vuln = cwe_refiner.refine_cwe(vuln)
            # Enrich with CWE database
            enriched = cwe_database.enrich_vulnerability(vuln.cwe_id)
            if enriched["cwe_name"]:
                vuln.cwe_name = enriched["cwe_name"]
            if enriched["cwe_description"]:
                vuln.cwe_description = enriched["cwe_description"]
        
        # Filter false positives
        vulnerabilities = triage_engine.filter_false_positives(vulnerabilities)
        
        false_positives = sum(1 for v in vulnerabilities if v.is_false_positive)
        logger.info(f"LLM triage complete. Filtered {false_positives} false positives.")
    else:
        logger.info("Skipping LLM triage (--skip-llm flag set)")
    
    # Stage 5: Report Generation
    logger.info("=" * 60)
    logger.info("STAGE 5: REPORT GENERATION")
    logger.info("=" * 60)
    
    # Generate CSV report
    csv_path = args.output_dir / "vulnerabilities.csv"
    logger.info(f"Generating CSV report: {csv_path}")
    csv_generator = CSVGenerator(csv_path)
    csv_generator.generate(vulnerabilities)
    
    # Generate HTML report
    html_path = args.output_dir / "vulnerabilities.html"
    logger.info(f"Generating HTML report: {html_path}")
    html_reporter = HTMLReporter(html_path)
    html_reporter.generate(vulnerabilities, aggregated_results)
    
    # Calculate and log metrics
    metrics = MetricsCalculator.calculate_metrics(vulnerabilities, aggregated_results)
    logger.info("=" * 60)
    logger.info("ANALYSIS COMPLETE")
    logger.info("=" * 60)
    logger.info(f"Total vulnerabilities: {metrics['total_vulnerabilities']}")
    logger.info(f"By severity: {metrics['by_severity']}")
    logger.info(f"False positive rate: {metrics['false_positive_rate']:.2%}")
    logger.info(f"Average confidence: {metrics['average_confidence']:.2f}")
    logger.info(f"Reports saved to: {args.output_dir}")
    
    return 0


if __name__ == "__main__":
    sys.exit(main())

