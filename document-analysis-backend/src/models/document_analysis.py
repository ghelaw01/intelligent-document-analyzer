from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import json

db = SQLAlchemy()

class DocumentAnalysis(db.Model):
    __tablename__ = 'document_analyses'
    
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    file_type = db.Column(db.String(50), nullable=False)
    file_size = db.Column(db.Integer)
    language = db.Column(db.String(10))
    
    # Content analysis
    text_content = db.Column(db.Text)
    word_count = db.Column(db.Integer)
    page_count = db.Column(db.Integer)
    
    # Security analysis
    security_score = db.Column(db.Float)
    threat_indicators = db.Column(db.Text)  # JSON string
    classification_level = db.Column(db.String(50))
    
    # NLP analysis
    sentiment_score = db.Column(db.Float)
    entities = db.Column(db.Text)  # JSON string
    keywords = db.Column(db.Text)  # JSON string
    topics = db.Column(db.Text)  # JSON string
    
    # Metadata
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    processed_at = db.Column(db.DateTime)
    processing_time = db.Column(db.Float)
    
    def to_dict(self):
        return {
            'id': self.id,
            'filename': self.filename,
            'file_type': self.file_type,
            'file_size': self.file_size,
            'language': self.language,
            'word_count': self.word_count,
            'page_count': self.page_count,
            'security_score': self.security_score,
            'threat_indicators': json.loads(self.threat_indicators) if self.threat_indicators else [],
            'classification_level': self.classification_level,
            'sentiment_score': self.sentiment_score,
            'entities': json.loads(self.entities) if self.entities else [],
            'keywords': json.loads(self.keywords) if self.keywords else [],
            'topics': json.loads(self.topics) if self.topics else [],
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'processed_at': self.processed_at.isoformat() if self.processed_at else None,
            'processing_time': self.processing_time
        }

class ThreatIndicator(db.Model):
    __tablename__ = 'threat_indicators'
    
    id = db.Column(db.Integer, primary_key=True)
    indicator_type = db.Column(db.String(100), nullable=False)
    pattern = db.Column(db.String(500), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20))  # low, medium, high, critical
    category = db.Column(db.String(100))
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def to_dict(self):
        return {
            'id': self.id,
            'indicator_type': self.indicator_type,
            'pattern': self.pattern,
            'description': self.description,
            'severity': self.severity,
            'category': self.category,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }

class EntityExtraction(db.Model):
    __tablename__ = 'entity_extractions'
    
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.Integer, db.ForeignKey('document_analyses.id'), nullable=False)
    entity_text = db.Column(db.String(500), nullable=False)
    entity_type = db.Column(db.String(100), nullable=False)
    confidence_score = db.Column(db.Float)
    start_position = db.Column(db.Integer)
    end_position = db.Column(db.Integer)
    context = db.Column(db.Text)
    
    def to_dict(self):
        return {
            'id': self.id,
            'document_id': self.document_id,
            'entity_text': self.entity_text,
            'entity_type': self.entity_type,
            'confidence_score': self.confidence_score,
            'start_position': self.start_position,
            'end_position': self.end_position,
            'context': self.context
        }

class SecurityClassification(db.Model):
    __tablename__ = 'security_classifications'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    level = db.Column(db.Integer, nullable=False)  # 1-5 scale
    description = db.Column(db.Text)
    keywords = db.Column(db.Text)  # JSON string
    patterns = db.Column(db.Text)  # JSON string
    color_code = db.Column(db.String(7))  # hex color
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'level': self.level,
            'description': self.description,
            'keywords': json.loads(self.keywords) if self.keywords else [],
            'patterns': json.loads(self.patterns) if self.patterns else [],
            'color_code': self.color_code
        }

