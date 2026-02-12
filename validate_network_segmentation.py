#!/usr/bin/env python3
"""
================================================================================
Script: validate_network_segmentation.py
Purpose: Technical assurance validation for OT network segmentation
Framework Mapping: NIST CSF 2.0 (PR.AC-5), IEC 62443-3-2 (SR 3.1), 
                   MITRE ATT&CK (T1021, T1570)
================================================================================

Author: STAF Research Team
Version: 1.0
Python: 3.7+

Description:
    This script validates network segmentation controls in OT environments:
    - Zone-to-zone communication rules
    - Conduit security configurations
    - Firewall rule compliance
    - Unauthorized lateral movement detection
    
    Results are output in JSON format for ingestion into ELK stack.

SANITIZATION NOTICE: This is a template script. Adapt zone definitions,
IP ranges, and validation rules according to your organization's network
architecture and security baseline.
"""

import json
import socket
import subprocess
import platform
import argparse
from datetime import datetime
from typing import Dict, List, Any, Optional
from collections import defaultdict
import sys

# ============================================================================
# CONFIGURATION SECTION - Customize for your environment
# ============================================================================

class STAFConfig:
    """Configuration class for STAF network segmentation validation"""
    
    # OT Network Zones (ISA-99/IEC 62443 compliant)
    # Customize these definitions for your specific network architecture
    NETWORK_ZONES = {
        "Level_0": {
            "description": "Physical Process (Sensors, Actuators, PLCs)",
            "ip_ranges": ["10.10.0.0/24", "10.10.1.0/24"],
            "security_level": "SL-3",
            "allowed_protocols": ["Modbus/TCP", "DNP3", "OPC-UA"]
        },
        "Level_1": {
            "description": "Basic Control (Local HMI, Controllers)",
            "ip_ranges": ["10.10.10.0/24"],
            "security_level": "SL-3",
            "allowed_protocols": ["Modbus/TCP", "OPC-UA", "RDP"]
        },
        "Level_2": {
            "description": "Supervisory Control (SCADA, Historian)",
            "ip_ranges": ["10.10.20.0/24"],
            "security_level": "SL-2",
            "allowed_protocols": ["OPC-UA", "HTTPS", "SQL"]
        },
        "Level_3": {
            "description": "Operations Management (Engineering Workstations)",
            "ip_ranges": ["10.10.30.0/24"],
            "security_level": "SL-2",
            "allowed_protocols": ["HTTPS", "RDP", "SSH"]
        },
        "DMZ": {
            "description": "Demilitarized Zone",
            "ip_ranges": ["172.16.1.0/24"],
            "security_level": "SL-2",
            "allowed_protocols": ["HTTPS", "SSH"]
        }
    }
    
    # Allowed communication paths (zone-to-zone conduits)
    # Format: (source_zone, destination_zone, allowed_ports, business_justification)
    ALLOWED_CONDUITS = [
        ("Level_1", "Level_0", [502, 20000], "SCADA to PLC communication"),
        ("Level_2", "Level_1", [4840, 443], "OPC-UA and HTTPS monitoring"),
        ("Level_3", "Level_2", [3389, 443, 1433], "Engineering access and database"),
        ("DMZ", "Level_3", [443, 22], "Controlled external access"),
    ]
    
    # Prohibited communication patterns (unauthorized lateral movement)
    PROHIBITED_PATTERNS = [
        ("Level_0", "Level_2", "Direct PLC to SCADA bypass"),
        ("Level_0", "Level_3", "Direct PLC to Engineering bypass"),
        ("Level_0", "DMZ", "PLC to external network"),
        ("DMZ", "Level_0", "External to PLC direct access"),
        ("DMZ", "Level_1", "External to Control System direct access"),
    ]
    
    # Framework mappings
    FRAMEWORK_MAPPINGS = {
        "NIST_CSF": "PR.AC-5 (Network Integrity)",
        "IEC_62443": "SR 3.1 (Communication Integrity), SR 5.1 (Network Segmentation)",
        "MITRE_ATTACK": "T1021 (Remote Services), T1570 (Lateral Tool Transfer)"
    }
    
    # Validation thresholds
    MAX_ALLOWED_PORTS_PER_ZONE = 10
    SESSION_TIMEOUT_MINUTES = 15
    CRITICAL_PORT_THRESHOLD = 5  # Alert if more than 5 critical ports open


# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def get_timestamp() -> str:
    """Get ISO 8601 formatted timestamp"""
    return datetime.utcnow().strftime("%Y-%m-%dTH:%M:%S.%fZ")


def get_system_info() -> Dict[str, str]:
    """Collect system information"""
    return {
        "hostname": socket.gethostname(),
        "platform": platform.system(),
        "platform_release": platform.release(),
        "platform_version": platform.version(),
        "architecture": platform.machine(),
        "ip_address": socket.gethostbyname(socket.gethostname()),
        "timestamp": get_timestamp()
    }


def check_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    """
    Check if a specific port is open on a host
    
    Args:
        host: Target hostname or IP address
        port: Port number to check
        timeout: Connection timeout in seconds
        
    Returns:
        True if port is open, False otherwise
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception as e:
        return False


# ============================================================================
# VALIDATION CLASSES
# ============================================================================

class NetworkSegmentationValidator:
    """Main validator class for network segmentation checks"""
    
    def __init__(self, config: STAFConfig = None):
        self.config = config or STAFConfig()
        self.results = []
        self.system_info = get_system_info()
        
    def validate_zone_isolation(self) -> Dict[str, Any]:
        """
        Validate that network zones are properly isolated
        
        Returns:
            Validation result dictionary
        """
        check_name = "Zone_Isolation_Validation"
        print(f"  [*] Running: {check_name}...", end="")
        
        try:
            isolation_issues = []
            
            # Check for unauthorized cross-zone communication
            for source_zone, dest_zone, reason in self.config.PROHIBITED_PATTERNS:
                # Simulate checking firewall rules (in real implementation, 
                # this would query actual firewall/ACL configurations)
                
                # Template: This is where you'd integrate with your firewall API
                # Example: is_blocked = check_firewall_rule(source_zone, dest_zone)
                
                # For demonstration, we'll show the validation logic
                validation_result = {
                    "source_zone": source_zone,
                    "destination_zone": dest_zone,
                    "pattern": reason,
                    "should_be_blocked": True,
                    # "is_blocked": is_blocked,  # Actual check result
                    "status": "CHECK_REQUIRED"  # Placeholder for actual validation
                }
                
                isolation_issues.append(validation_result)
            
            result = {
                "check_name": check_name,
                "status": "PASS" if len(isolation_issues) == 0 else "REVIEW",
                "timestamp": get_timestamp(),
                "total_prohibited_patterns": len(self.config.PROHIBITED_PATTERNS),
                "patterns_validated": isolation_issues,
                "risk": "NONE" if len(isolation_issues) == 0 else "MEDIUM",
                "recommendation": "Review firewall rules to ensure all prohibited patterns are blocked" if isolation_issues else "Configuration compliant",
                "framework_mapping": {
                    "nist_csf": "PR.AC-5",
                    "iec_62443": "SR 5.1",
                    "mitre_attack": "T1570"
                }
            }
            
            print(" ✓" if result["status"] == "PASS" else " ⚠")
            return result
            
        except Exception as e:
            print(" ✗")
            return {
                "check_name": check_name,
                "status": "ERROR",
                "error_message": str(e),
                "timestamp": get_timestamp()
            }
    
    def validate_conduit_security(self) -> Dict[str, Any]:
        """
        Validate security of allowed communication conduits
        
        Returns:
            Validation result dictionary
        """
        check_name = "Conduit_Security_Validation"
        print(f"  [*] Running: {check_name}...", end="")
        
        try:
            conduit_checks = []
            non_compliant_count = 0
            
            for source, destination, allowed_ports, justification in self.config.ALLOWED_CONDUITS:
                # Validate each conduit
                conduit_result = {
                    "source_zone": source,
                    "destination_zone": destination,
                    "allowed_ports": allowed_ports,
                    "business_justification": justification,
                    "ports_count": len(allowed_ports),
                    "compliant": len(allowed_ports) <= self.config.MAX_ALLOWED_PORTS_PER_ZONE
                }
                
                if not conduit_result["compliant"]:
                    non_compliant_count += 1
                    conduit_result["recommendation"] = f"Reduce open ports to ≤ {self.config.MAX_ALLOWED_PORTS_PER_ZONE}"
                else:
                    conduit_result["recommendation"] = "Configuration compliant"
                
                conduit_checks.append(conduit_result)
            
            result = {
                "check_name": check_name,
                "status": "PASS" if non_compliant_count == 0 else "FAIL",
                "timestamp": get_timestamp(),
                "total_conduits": len(self.config.ALLOWED_CONDUITS),
                "compliant_conduits": len(conduit_checks) - non_compliant_count,
                "non_compliant_conduits": non_compliant_count,
                "conduit_details": conduit_checks,
                "risk": "NONE" if non_compliant_count == 0 else "MEDIUM",
                "recommendation": f"Review and minimize open ports in {non_compliant_count} conduit(s)" if non_compliant_count > 0 else "All conduits compliant",
                "framework_mapping": {
                    "nist_csf": "PR.AC-5",
                    "iec_62443": "SR 3.1",
                    "mitre_attack": "T1021"
                }
            }
            
            print(" ✓" if result["status"] == "PASS" else " ✗")
            return result
            
        except Exception as e:
            print(" ✗")
            return {
                "check_name": check_name,
                "status": "ERROR",
                "error_message": str(e),
                "timestamp": get_timestamp()
            }
    
    def validate_zone_definitions(self) -> Dict[str, Any]:
        """
        Validate that all network zones are properly defined and documented
        
        Returns:
            Validation result dictionary
        """
        check_name = "Zone_Definition_Validation"
        print(f"  [*] Running: {check_name}...", end="")
        
        try:
            zone_validations = []
            issues_found = 0
            
            for zone_name, zone_config in self.config.NETWORK_ZONES.items():
                # Validate zone configuration completeness
                has_description = bool(zone_config.get("description"))
                has_ip_ranges = bool(zone_config.get("ip_ranges"))
                has_security_level = bool(zone_config.get("security_level"))
                has_protocols = bool(zone_config.get("allowed_protocols"))
                
                is_complete = all([has_description, has_ip_ranges, 
                                  has_security_level, has_protocols])
                
                if not is_complete:
                    issues_found += 1
                
                zone_validation = {
                    "zone_name": zone_name,
                    "description": zone_config.get("description", "N/A"),
                    "security_level": zone_config.get("security_level", "NOT_DEFINED"),
                    "ip_range_count": len(zone_config.get("ip_ranges", [])),
                    "allowed_protocol_count": len(zone_config.get("allowed_protocols", [])),
                    "configuration_complete": is_complete,
                    "recommendation": "Configuration complete" if is_complete else "Complete zone definition with missing attributes"
                }
                
                zone_validations.append(zone_validation)
            
            result = {
                "check_name": check_name,
                "status": "PASS" if issues_found == 0 else "FAIL",
                "timestamp": get_timestamp(),
                "total_zones": len(self.config.NETWORK_ZONES),
                "complete_zones": len(zone_validations) - issues_found,
                "incomplete_zones": issues_found,
                "zone_details": zone_validations,
                "risk": "NONE" if issues_found == 0 else "LOW",
                "recommendation": f"Complete configuration for {issues_found} zone(s)" if issues_found > 0 else "All zones properly defined",
                "framework_mapping": {
                    "nist_csf": "ID.AM-3 (Organizational communication)",
                    "iec_62443": "SR 1.1 (Human user authentication)",
                    "mitre_attack": "N/A"
                }
            }
            
            print(" ✓" if result["status"] == "PASS" else " ✗")
            return result
            
        except Exception as e:
            print(" ✗")
            return {
                "check_name": check_name,
                "status": "ERROR",
                "error_message": str(e),
                "timestamp": get_timestamp()
            }
    
    def generate_report(self) -> Dict[str, Any]:
        """
        Generate comprehensive validation report
        
        Returns:
            Complete validation report
        """
        print("\n" + "="*60)
        print("STAF Network Segmentation Validation")
        print("="*60 + "\n")
        
        print(f"Target System: {self.system_info['hostname']}")
        print(f"Platform: {self.system_info['platform']} {self.system_info['platform_release']}")
        print(f"Timestamp: {self.system_info['timestamp']}\n")
        
        print("Executing validation checks...\n")
        
        # Execute all validation checks
        self.results = [
            self.validate_zone_definitions(),
            self.validate_zone_isolation(),
            self.validate_conduit_security()
        ]
        
        # Calculate summary statistics
        total_checks = len(self.results)
        passed = sum(1 for r in self.results if r["status"] == "PASS")
        failed = sum(1 for r in self.results if r["status"] == "FAIL")
        errors = sum(1 for r in self.results if r["status"] == "ERROR")
        review = sum(1 for r in self.results if r["status"] == "REVIEW")
        
        compliance_score = round((passed / total_checks) * 100, 2) if total_checks > 0 else 0
        
        summary = {
            "total_checks": total_checks,
            "passed": passed,
            "failed": failed,
            "errors": errors,
            "review_required": review,
            "compliance_score": compliance_score
        }
        
        # Compile final report
        report = {
            "system_info": self.system_info,
            "framework_mappings": self.config.FRAMEWORK_MAPPINGS,
            "validation_results": self.results,
            "summary": summary,
            "criticality_level": "HIGH",
            "report_version": "1.0"
        }
        
        # Display summary
        print("\n" + "="*60)
        print("Validation Summary")
        print("="*60)
        print(f"Total Checks: {summary['total_checks']}")
        print(f"Passed: {summary['passed']}")
        print(f"Failed: {summary['failed']}")
        print(f"Errors: {summary['errors']}")
        print(f"Review Required: {summary['review_required']}")
        print(f"Compliance Score: {summary['compliance_score']}%")
        print("="*60 + "\n")
        
        return report


# ============================================================================
# MAIN EXECUTION
# ============================================================================

def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description="STAF Network Segmentation Validation Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        '-o', '--output',
        type=str,
        default='staf_network_validation.json',
        help='Output file path for JSON report (default: staf_network_validation.json)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    
    args = parser.parse_args()
    
    # Initialize validator
    validator = NetworkSegmentationValidator()
    
    # Generate report
    report = validator.generate_report()
    
    # Save to file
    try:
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"Report saved to: {args.output}")
        
        # Also print to stdout for ELK ingestion
        if args.verbose:
            print("\nJSON Output:")
            print(json.dumps(report, indent=2))
        else:
            # Print compact JSON for log ingestion
            print(json.dumps(report))
            
    except Exception as e:
        print(f"Error saving report: {e}", file=sys.stderr)
        return 1
    
    # Return exit code based on validation results
    if report['summary']['failed'] > 0 or report['summary']['errors'] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
