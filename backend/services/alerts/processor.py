"""Main alert processor - Refactored from alert_engine.py"""
import logging
from sqlalchemy.orm import Session

from services.alerts.rule_evaluator import AlertRuleEvaluator
from services.alerts.aggregation import AlertAggregator
from services.alerts.noise_reduction import AlertNoiseReducer

logger = logging.getLogger(__name__)


class AlertProcessor:
    """Main alert processing orchestrator"""
    
    def __init__(self, db: Session):
        self.db = db
        self.rule_evaluator = AlertRuleEvaluator(db)
        self.aggregator = AlertAggregator(db)
        self.noise_reducer = AlertNoiseReducer(db)
    
    def process_alerts(self):
        """Main alert processing pipeline"""
        try:
            # Step 1: Evaluate alert rules
            logger.info("Starting alert rule evaluation")
            self.rule_evaluator.evaluate_all_rules()
            
            # Step 2: Process alert aggregation
            logger.info("Starting alert aggregation")
            self.aggregator.process_aggregation()
            
            # Step 3: Process noise reduction
            logger.info("Starting alert noise reduction")
            self.noise_reducer.process_noise_reduction()
            
            logger.info("Alert processing completed successfully")
            
        except Exception as e:
            logger.error(f"Alert processing failed: {e}")
            raise


def check_alert_rules(db: Session):
    """
    Legacy function for backward compatibility.
    Use AlertProcessor for new code.
    """
    processor = AlertProcessor(db)
    processor.process_alerts()


def process_alert_aggregation(db: Session):
    """
    Legacy function for backward compatibility.
    Use AlertProcessor for new code.
    """
    processor = AlertProcessor(db)
    processor.process_alerts()


def process_alert_noise_reduction(db: Session):
    """
    Legacy function for backward compatibility.
    Use AlertProcessor for new code.
    """
    processor = AlertProcessor(db)
    processor.process_alerts()