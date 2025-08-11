from flask import Blueprint, jsonify, request
from flask_cors import cross_origin
import os
import json
import tempfile
import base64
from datetime import datetime
from src.models.document_analysis import DocumentAnalysis, ThreatIndicator, EntityExtraction, SecurityClassification, db
from src.utils.document_processor import DocumentProcessor

doc_bp = Blueprint('document', __name__)

# Initialize document processor
processor = DocumentProcessor()

@doc_bp.route('/upload', methods=['POST'])
@cross_origin()
def upload_document():
    """
    Upload and analyze a document
    """
    try:
        data = request.json
        
        if not data or 'file_content' not in data or 'filename' not in data:
            return jsonify({'error': 'Missing file content or filename'}), 400
        
        # Decode base64 file content
        try:
            file_content = base64.b64decode(data['file_content'])
        except Exception as e:
            return jsonify({'error': 'Invalid file content encoding'}), 400
        
        filename = data['filename']
        
        # Create temporary file
        with tempfile.NamedTemporaryFile(delete=False, suffix=f".{filename.split('.')[-1]}") as temp_file:
            temp_file.write(file_content)
            temp_file_path = temp_file.name
        
        try:
            # Perform comprehensive analysis
            analysis_results = processor.comprehensive_analysis(temp_file_path, filename)
            
            if 'error' in analysis_results:
                return jsonify(analysis_results), 400
            
            # Save to database
            document_analysis = DocumentAnalysis(
                filename=analysis_results['filename'],
                file_type=analysis_results['file_type'],
                file_size=analysis_results['file_size'],
                language=analysis_results['language'],
                text_content=analysis_results['text_content'],
                word_count=analysis_results['word_count'],
                page_count=analysis_results['page_count'],
                security_score=analysis_results['security_score'],
                threat_indicators=json.dumps(analysis_results['threat_indicators']),
                classification_level=analysis_results['classification_level'],
                sentiment_score=analysis_results['sentiment_score'],
                entities=json.dumps(analysis_results['entities']),
                keywords=json.dumps(analysis_results['keywords']),
                topics=json.dumps(analysis_results['topics']),
                processed_at=datetime.utcnow(),
                processing_time=analysis_results['processing_time']
            )
            
            db.session.add(document_analysis)
            db.session.commit()
            
            # Save entities separately for detailed analysis
            for entity in analysis_results['entities']:
                entity_extraction = EntityExtraction(
                    document_id=document_analysis.id,
                    entity_text=entity['text'],
                    entity_type=entity['type'],
                    confidence_score=entity['confidence'],
                    start_position=entity.get('start'),
                    end_position=entity.get('end')
                )
                db.session.add(entity_extraction)
            
            db.session.commit()
            
            # Prepare response
            response = {
                'analysis_id': document_analysis.id,
                'filename': analysis_results['filename'],
                'file_type': analysis_results['file_type'],
                'file_size': analysis_results['file_size'],
                'language': analysis_results['language'],
                'word_count': analysis_results['word_count'],
                'page_count': analysis_results['page_count'],
                'sentiment_score': analysis_results['sentiment_score'],
                'classification_level': analysis_results['classification_level'],
                'security_score': analysis_results['security_score'],
                'processing_time': analysis_results['processing_time'],
                'entities_count': len(analysis_results['entities']),
                'keywords_count': len(analysis_results['keywords']),
                'topics_count': len(analysis_results['topics']),
                'threats_count': len(analysis_results['threat_indicators']),
                'summary': {
                    'entities': analysis_results['entities'][:10],  # Top 10 entities
                    'keywords': analysis_results['keywords'][:10],  # Top 10 keywords
                    'topics': analysis_results['topics'],
                    'threat_indicators': analysis_results['threat_indicators']
                }
            }
            
            return jsonify(response)
            
        finally:
            # Clean up temporary file
            if os.path.exists(temp_file_path):
                os.unlink(temp_file_path)
                
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/analyze-text', methods=['POST'])
@cross_origin()
def analyze_text():
    """
    Analyze raw text content
    """
    try:
        data = request.json
        
        if not data or 'text' not in data:
            return jsonify({'error': 'Missing text content'}), 400
        
        text_content = data['text']
        filename = data.get('filename', 'text_input.txt')
        
        if not text_content.strip():
            return jsonify({'error': 'Empty text content'}), 400
        
        # Create temporary file with text content
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt', encoding='utf-8') as temp_file:
            temp_file.write(text_content)
            temp_file_path = temp_file.name
        
        try:
            # Perform analysis
            analysis_results = processor.comprehensive_analysis(temp_file_path, filename)
            
            if 'error' in analysis_results:
                return jsonify(analysis_results), 400
            
            # Save to database
            document_analysis = DocumentAnalysis(
                filename=analysis_results['filename'],
                file_type='txt',
                file_size=len(text_content.encode('utf-8')),
                language=analysis_results['language'],
                text_content=analysis_results['text_content'],
                word_count=analysis_results['word_count'],
                page_count=1,
                security_score=analysis_results['security_score'],
                threat_indicators=json.dumps(analysis_results['threat_indicators']),
                classification_level=analysis_results['classification_level'],
                sentiment_score=analysis_results['sentiment_score'],
                entities=json.dumps(analysis_results['entities']),
                keywords=json.dumps(analysis_results['keywords']),
                topics=json.dumps(analysis_results['topics']),
                processed_at=datetime.utcnow(),
                processing_time=analysis_results['processing_time']
            )
            
            db.session.add(document_analysis)
            db.session.commit()
            
            return jsonify({
                'analysis_id': document_analysis.id,
                'results': analysis_results
            })
            
        finally:
            # Clean up temporary file
            if os.path.exists(temp_file_path):
                os.unlink(temp_file_path)
                
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/analyses', methods=['GET'])
@cross_origin()
def get_analyses():
    """
    Get all document analyses
    """
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 20, type=int)
        
        analyses = DocumentAnalysis.query.order_by(
            DocumentAnalysis.created_at.desc()
        ).paginate(
            page=page, 
            per_page=per_page, 
            error_out=False
        )
        
        return jsonify({
            'analyses': [analysis.to_dict() for analysis in analyses.items],
            'total': analyses.total,
            'pages': analyses.pages,
            'current_page': page,
            'per_page': per_page
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/analyses/<int:analysis_id>', methods=['GET'])
@cross_origin()
def get_analysis(analysis_id):
    """
    Get specific document analysis
    """
    try:
        analysis = DocumentAnalysis.query.get_or_404(analysis_id)
        
        # Get related entities
        entities = EntityExtraction.query.filter_by(document_id=analysis_id).all()
        
        result = analysis.to_dict()
        result['detailed_entities'] = [entity.to_dict() for entity in entities]
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/threat-indicators', methods=['GET'])
@cross_origin()
def get_threat_indicators():
    """
    Get all threat indicators
    """
    try:
        indicators = ThreatIndicator.query.filter_by(is_active=True).all()
        return jsonify([indicator.to_dict() for indicator in indicators])
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/threat-indicators', methods=['POST'])
@cross_origin()
def create_threat_indicator():
    """
    Create new threat indicator
    """
    try:
        data = request.json
        
        indicator = ThreatIndicator(
            indicator_type=data['indicator_type'],
            pattern=data['pattern'],
            description=data.get('description', ''),
            severity=data.get('severity', 'medium'),
            category=data.get('category', 'general')
        )
        
        db.session.add(indicator)
        db.session.commit()
        
        return jsonify(indicator.to_dict()), 201
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/security-classifications', methods=['GET'])
@cross_origin()
def get_security_classifications():
    """
    Get security classification levels
    """
    classifications = [
        {
            'name': 'UNCLASSIFIED',
            'level': 1,
            'description': 'Information that does not require protection',
            'color_code': '#28a745'
        },
        {
            'name': 'SENSITIVE',
            'level': 2,
            'description': 'Information requiring basic protection',
            'color_code': '#ffc107'
        },
        {
            'name': 'RESTRICTED',
            'level': 3,
            'description': 'Information requiring moderate protection',
            'color_code': '#fd7e14'
        },
        {
            'name': 'CONFIDENTIAL',
            'level': 4,
            'description': 'Information requiring substantial protection',
            'color_code': '#dc3545'
        },
        {
            'name': 'SECRET',
            'level': 5,
            'description': 'Information requiring the highest level of protection',
            'color_code': '#6f42c1'
        }
    ]
    
    return jsonify(classifications)

@doc_bp.route('/statistics', methods=['GET'])
@cross_origin()
def get_statistics():
    """
    Get analysis statistics
    """
    try:
        total_documents = DocumentAnalysis.query.count()
        
        # Classification distribution
        classifications = db.session.query(
            DocumentAnalysis.classification_level,
            db.func.count(DocumentAnalysis.id)
        ).group_by(DocumentAnalysis.classification_level).all()
        
        # Language distribution
        languages = db.session.query(
            DocumentAnalysis.language,
            db.func.count(DocumentAnalysis.id)
        ).group_by(DocumentAnalysis.language).all()
        
        # File type distribution
        file_types = db.session.query(
            DocumentAnalysis.file_type,
            db.func.count(DocumentAnalysis.id)
        ).group_by(DocumentAnalysis.file_type).all()
        
        # Threat statistics
        threat_counts = {}
        all_analyses = DocumentAnalysis.query.all()
        for analysis in all_analyses:
            if analysis.threat_indicators:
                threats = json.loads(analysis.threat_indicators)
                for threat in threats:
                    threat_type = threat.get('type', 'unknown')
                    threat_counts[threat_type] = threat_counts.get(threat_type, 0) + 1
        
        # Average processing time
        avg_processing_time = db.session.query(
            db.func.avg(DocumentAnalysis.processing_time)
        ).scalar() or 0
        
        return jsonify({
            'total_documents': total_documents,
            'classification_distribution': [
                {'classification': cls, 'count': count} 
                for cls, count in classifications
            ],
            'language_distribution': [
                {'language': lang, 'count': count} 
                for lang, count in languages
            ],
            'file_type_distribution': [
                {'file_type': ft, 'count': count} 
                for ft, count in file_types
            ],
            'threat_distribution': [
                {'threat_type': threat_type, 'count': count}
                for threat_type, count in threat_counts.items()
            ],
            'average_processing_time': round(avg_processing_time, 2)
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/search', methods=['POST'])
@cross_origin()
def search_documents():
    """
    Search documents by content, entities, or metadata
    """
    try:
        data = request.json
        query = data.get('query', '').strip()
        
        if not query:
            return jsonify({'error': 'Search query is required'}), 400
        
        # Search in multiple fields
        results = DocumentAnalysis.query.filter(
            db.or_(
                DocumentAnalysis.filename.contains(query),
                DocumentAnalysis.text_content.contains(query),
                DocumentAnalysis.entities.contains(query),
                DocumentAnalysis.keywords.contains(query),
                DocumentAnalysis.classification_level.contains(query)
            )
        ).order_by(DocumentAnalysis.created_at.desc()).limit(50).all()
        
        return jsonify({
            'query': query,
            'results': [analysis.to_dict() for analysis in results],
            'count': len(results)
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@doc_bp.route('/sample-analysis', methods=['GET'])
@cross_origin()
def get_sample_analysis():
    """
    Get sample analysis for demonstration
    """
    sample_text = """
    CONFIDENTIAL INTELLIGENCE REPORT
    
    Subject: Cybersecurity Threat Assessment
    Date: January 15, 2024
    Classification: CONFIDENTIAL
    
    Executive Summary:
    Recent intelligence indicates increased cyber attack activity targeting critical infrastructure.
    Multiple threat actors have been observed conducting reconnaissance against power grid systems
    and water treatment facilities. The following indicators have been identified:
    
    1. Suspicious network traffic from IP addresses 192.168.1.100 and 10.0.0.50
    2. Malware samples detected with signatures matching known APT groups
    3. Phishing campaigns targeting energy sector employees
    4. Unauthorized access attempts to SCADA systems
    
    Recommendations:
    - Implement enhanced monitoring of critical systems
    - Conduct security awareness training for all personnel
    - Update threat detection signatures
    - Coordinate with law enforcement agencies
    
    Contact: analyst@security.gov
    Phone: (555) 123-4567
    
    This document contains sensitive information and should be handled according to security protocols.
    """
    
    try:
        # Create temporary file with sample text
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt', encoding='utf-8') as temp_file:
            temp_file.write(sample_text)
            temp_file_path = temp_file.name
        
        try:
            # Perform analysis
            analysis_results = processor.comprehensive_analysis(temp_file_path, 'sample_intelligence_report.txt')
            return jsonify(analysis_results)
            
        finally:
            # Clean up temporary file
            if os.path.exists(temp_file_path):
                os.unlink(temp_file_path)
                
    except Exception as e:
        return jsonify({'error': str(e)}), 500

