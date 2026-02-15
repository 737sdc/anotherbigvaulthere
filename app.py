"""
VAULT SERVER PROFESIONAL
Compatible 100% con VineTrimmer y su vaults.py
Versión: 2.0
"""

import os
import json
import logging
import hashlib
import time
import uuid
from datetime import datetime
from functools import wraps
from typing import Dict, Any, Optional, List, Tuple
from enum import Enum

from flask import Flask, request, jsonify, g
from flask_cors import CORS
import pymysql
from pymysql.cursors import DictCursor
import redis
from dotenv import load_dotenv

# Cargar variables de entorno
load_dotenv()

# ============================================
# CONFIGURACIÓN
# ============================================

class Config:
    """Configuración del servidor"""
    
    # Servidor
    HOST = os.getenv('HOST', '0.0.0.0')
    PORT = int(os.getenv('PORT', 5000))
    DEBUG = os.getenv('DEBUG', 'False').lower() == 'true'
    SECRET_KEY = os.getenv('SECRET_KEY', 'mi-clave-secreta-cambiar-en-produccion')
    
    # Tokens válidos (separados por coma)
    VALID_TOKENS = [t.strip() for t in os.getenv('VALID_TOKENS', '').split(',') if t.strip()]
    if not VALID_TOKENS:
        VALID_TOKENS = ['200b7ed36ca103343a17240343327c8886e05c46449b7bf']  # Token por defecto
    
    # Base de datos MySQL
    DB_HOST = os.getenv('MYSQL_HOST', 'localhost')
    DB_PORT = int(os.getenv('MYSQL_PORT', 3306))
    DB_USER = os.getenv('MYSQL_USER', 'root')
    DB_PASSWORD = os.getenv('MYSQL_PASSWORD', '')
    DB_NAME = os.getenv('MYSQL_DATABASE', 'vault_db')
    
    # Redis (opcional, para sesiones)
    REDIS_URL = os.getenv('REDIS_URL', None)
    
    # Límites
    SESSION_TIMEOUT = int(os.getenv('SESSION_TIMEOUT', 3600))  # 1 hora
    MAX_KEYS_PER_REQUEST = int(os.getenv('MAX_KEYS_PER_REQUEST', 100))

# ============================================
# LOGGING
# ============================================

# Configurar logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('vault-server')

# Añadir handler para archivo
file_handler = logging.FileHandler('vault.log')
file_handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
logger.addHandler(file_handler)

# ============================================
# ENUMS (como en vaults.py original)
# ============================================

class InsertResult(Enum):
    """Resultado de inserción de keys"""
    FAILURE = 0
    SUCCESS = 1
    ALREADY_EXISTS = 2

class VaultType(Enum):
    """Tipos de vault (para compatibilidad)"""
    LOCAL = 1
    REMOTE = 2
    HTTP = 3
    HTTPAPI = 4

# ============================================
# GESTOR DE SESIONES
# ============================================

class SessionManager:
    """
    Maneja las sesiones de los clientes
    Similar a como lo hace vaults.py con AtomicSQL
    """
    
    def __init__(self):
        self.sessions = {}
        self.redis_client = None
        
        # Intentar conectar con Redis si está configurado
        if Config.REDIS_URL:
            try:
                self.redis_client = redis.from_url(Config.REDIS_URL)
                logger.info("✅ Redis conectado para sesiones")
            except Exception as e:
                logger.warning(f"⚠️ Redis no disponible, usando memoria: {e}")
    
    def create_session(self, token: str) -> str:
        """Crea una nueva sesión"""
        session_id = hashlib.sha256(
            f"{token}{time.time()}{os.urandom(16)}".encode()
        ).hexdigest()
        
        session_data = {
            'token': token,
            'created_at': time.time(),
            'expires_at': time.time() + Config.SESSION_TIMEOUT,
            'last_activity': time.time(),
            'requests_count': 0
        }
        
        # Guardar en Redis o memoria
        if self.redis_client:
            self.redis_client.setex(
                f"session:{session_id}",
                Config.SESSION_TIMEOUT,
                json.dumps(session_data)
            )
        else:
            self.sessions[session_id] = session_data
        
        logger.info(f"🆕 Sesión creada: {session_id[:8]}...")
        return session_id
    
    def verify_session(self, session_id: str) -> Optional[str]:
        """Verifica si una sesión es válida y devuelve el token"""
        if not session_id:
            return None
        
        session_data = None
        
        # Buscar en Redis o memoria
        if self.redis_client:
            data = self.redis_client.get(f"session:{session_id}")
            if data:
                session_data = json.loads(data)
                # Actualizar último acceso
                session_data['last_activity'] = time.time()
                session_data['requests_count'] += 1
                self.redis_client.setex(
                    f"session:{session_id}",
                    Config.SESSION_TIMEOUT,
                    json.dumps(session_data)
                )
        else:
            session_data = self.sessions.get(session_id)
            if session_data:
                if time.time() > session_data['expires_at']:
                    del self.sessions[session_id]
                    return None
                # Actualizar
                session_data['last_activity'] = time.time()
                session_data['requests_count'] += 1
        
        return session_data['token'] if session_data else None
    
    def delete_session(self, session_id: str):
        """Elimina una sesión"""
        if self.redis_client:
            self.redis_client.delete(f"session:{session_id}")
        else:
            self.sessions.pop(session_id, None)
    
    def get_session_stats(self) -> Dict:
        """Estadísticas de sesiones activas"""
        if self.redis_client:
            # No es fácil contar en Redis, devolver aproximado
            return {'active_sessions': 'usando Redis'}
        else:
            return {
                'active_sessions': len(self.sessions),
                'sessions': [
                    {
                        'id': sid[:8] + '...',
                        'created': datetime.fromtimestamp(s['created_at']).isoformat(),
                        'requests': s['requests_count']
                    }
                    for sid, s in list(self.sessions.items())[:10]
                ]
            }

# ============================================
# GESTOR DE BASE DE DATOS
# ============================================

class DatabaseManager:
    """
    Maneja todas las operaciones con la base de datos
    Similar a como vaults.py maneja las conexiones
    """
    
    def __init__(self):
        self.connection = None
        self.connect()
        self.init_tables()
    
    def connect(self) -> bool:
        """Conecta a la base de datos"""
        try:
            self.connection = pymysql.connect(
                host=Config.DB_HOST,
                port=Config.DB_PORT,
                user=Config.DB_USER,
                password=Config.DB_PASSWORD,
                database=Config.DB_NAME,
                cursorclass=DictCursor,
                charset='utf8mb4',
                autocommit=False
            )
            logger.info(f"✅ Conectado a MySQL: {Config.DB_HOST}/{Config.DB_NAME}")
            return True
        except Exception as e:
            logger.error(f"❌ Error conectando a MySQL: {e}")
            return False
    
    def init_tables(self):
        """Crea las tablas necesarias si no existen"""
        try:
            with self.connection.cursor() as cursor:
                # Tabla principal de keys (como en vaults.py)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS service_keys (
                        id          INTEGER AUTO_INCREMENT PRIMARY KEY,
                        kid         VARCHAR(255) NOT NULL,
                        key_        TEXT NOT NULL,
                        title       TEXT,
                        service     VARCHAR(255) NOT NULL,
                        created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                        UNIQUE KEY unique_kid_key (kid, key_(255), service)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """)
                
                # Tabla de logs de acceso
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS access_logs (
                        id          INTEGER AUTO_INCREMENT PRIMARY KEY,
                        session_id  VARCHAR(255),
                        token_hash  VARCHAR(255),
                        method      VARCHAR(50),
                        service     VARCHAR(255),
                        kid         VARCHAR(255),
                        success     BOOLEAN,
                        ip_address  VARCHAR(45),
                        user_agent  TEXT,
                        created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """)
                
                # Tabla de estadísticas
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS vault_stats (
                        id          INTEGER AUTO_INCREMENT PRIMARY KEY,
                        stat_date   DATE,
                        service     VARCHAR(255),
                        get_requests INTEGER DEFAULT 0,
                        insert_requests INTEGER DEFAULT 0,
                        keys_found  INTEGER DEFAULT 0,
                        keys_inserted INTEGER DEFAULT 0,
                        UNIQUE KEY unique_date_service (stat_date, service)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """)
                
                self.connection.commit()
                logger.info("✅ Tablas creadas/verificadas correctamente")
                
        except Exception as e:
            logger.error(f"❌ Error creando tablas: {e}")
            raise
    
    def get_key(self, service: str, kid: str, title: str = None) -> Optional[Dict]:
        """
        Obtiene una key de la base de datos
        Similar a SELECT en vaults.py
        """
        try:
            with self.connection.cursor() as cursor:
                cursor.execute("""
                    SELECT id, key_ as `key`, kid, title, created_at
                    FROM service_keys 
                    WHERE service = %s AND kid = %s
                    ORDER BY created_at DESC
                    LIMIT 1
                """, (service, kid))
                
                result = cursor.fetchone()
                
                # Si encontramos la key y hay título para actualizar
                if result and title and not result.get('title'):
                    cursor.execute("""
                        UPDATE service_keys 
                        SET title = %s 
                        WHERE id = %s
                    """, (title, result['id']))
                    self.connection.commit()
                    logger.debug(f"📝 Título actualizado para key {kid}")
                
                return result
                
        except Exception as e:
            logger.error(f"❌ Error en get_key: {e}")
            return None
    
    def insert_key(self, service: str, kid: str, key: str, title: str = None) -> InsertResult:
        """
        Inserta una nueva key
        Similar a INSERT en vaults.py
        """
        try:
            with self.connection.cursor() as cursor:
                # Verificar si ya existe
                cursor.execute("""
                    SELECT id FROM service_keys 
                    WHERE service = %s AND kid = %s AND key_ = %s
                """, (service, kid, key))
                
                if cursor.fetchone():
                    logger.info(f"ℹ️ Key ya existe: {service}/{kid}")
                    return InsertResult.ALREADY_EXISTS
                
                # Insertar nueva key
                cursor.execute("""
                    INSERT INTO service_keys (service, kid, key_, title)
                    VALUES (%s, %s, %s, %s)
                """, (service, kid, key, title))
                
                self.connection.commit()
                logger.info(f"✅ Key insertada: {service}/{kid}")
                return InsertResult.SUCCESS
                
        except Exception as e:
            logger.error(f"❌ Error insertando key: {e}")
            self.connection.rollback()
            return InsertResult.FAILURE
    
    def key_exists(self, service: str, kid: str, key: str) -> bool:
        """Verifica si una key ya existe"""
        try:
            with self.connection.cursor() as cursor:
                cursor.execute("""
                    SELECT id FROM service_keys 
                    WHERE service = %s AND kid = %s AND key_ = %s
                """, (service, kid, key))
                return cursor.fetchone() is not None
        except Exception as e:
            logger.error(f"❌ Error en key_exists: {e}")
            return False
    
    def get_keys_by_service(self, service: str, limit: int = 100) -> List[Dict]:
        """Obtiene todas las keys de un servicio"""
        try:
            with self.connection.cursor() as cursor:
                cursor.execute("""
                    SELECT kid, key_ as `key`, title, created_at
                    FROM service_keys 
                    WHERE service = %s
                    ORDER BY created_at DESC
                    LIMIT %s
                """, (service, limit))
                return cursor.fetchall()
        except Exception as e:
            logger.error(f"❌ Error en get_keys_by_service: {e}")
            return []
    
    def log_access(self, session_id: str, token_hash: str, method: str, 
                   service: str, kid: str, success: bool, ip: str, user_agent: str):
        """Registra un acceso en los logs"""
        try:
            with self.connection.cursor() as cursor:
                cursor.execute("""
                    INSERT INTO access_logs 
                    (session_id, token_hash, method, service, kid, success, ip_address, user_agent)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """, (session_id, token_hash, method, service, kid, success, ip, user_agent[:500]))
                self.connection.commit()
        except Exception as e:
            logger.error(f"❌ Error loggeando acceso: {e}")
    
    def update_stats(self, service: str, method: str, success: bool):
        """Actualiza estadísticas"""
        try:
            today = datetime.now().date()
            with self.connection.cursor() as cursor:
                # Intentar actualizar
                if method == 'GetKey':
                    if success:
                        cursor.execute("""
                            INSERT INTO vault_stats (stat_date, service, get_requests, keys_found)
                            VALUES (%s, %s, 1, 1)
                            ON DUPLICATE KEY UPDATE
                            get_requests = get_requests + 1,
                            keys_found = keys_found + 1
                        """, (today, service))
                    else:
                        cursor.execute("""
                            INSERT INTO vault_stats (stat_date, service, get_requests)
                            VALUES (%s, %s, 1)
                            ON DUPLICATE KEY UPDATE
                            get_requests = get_requests + 1
                        """, (today, service))
                else:  # InsertKey
                    if success:
                        cursor.execute("""
                            INSERT INTO vault_stats (stat_date, service, insert_requests, keys_inserted)
                            VALUES (%s, %s, 1, 1)
                            ON DUPLICATE KEY UPDATE
                            insert_requests = insert_requests + 1,
                            keys_inserted = keys_inserted + 1
                        """, (today, service))
                    else:
                        cursor.execute("""
                            INSERT INTO vault_stats (stat_date, service, insert_requests)
                            VALUES (%s, %s, 1)
                            ON DUPLICATE KEY UPDATE
                            insert_requests = insert_requests + 1
                        """, (today, service))
                
                self.connection.commit()
        except Exception as e:
            logger.error(f"❌ Error actualizando stats: {e}")
    
    def get_stats(self, days: int = 7) -> Dict:
        """Obtiene estadísticas de los últimos días"""
        try:
            with self.connection.cursor() as cursor:
                # Totales generales
                cursor.execute("SELECT COUNT(*) as total FROM service_keys")
                total_keys = cursor.fetchone()['total']
                
                # Keys por servicio
                cursor.execute("""
                    SELECT service, COUNT(*) as count
                    FROM service_keys
                    GROUP BY service
                    ORDER BY count DESC
                """)
                keys_by_service = cursor.fetchall()
                
                # Estadísticas por día
                cursor.execute("""
                    SELECT stat_date, service, get_requests, insert_requests, keys_found, keys_inserted
                    FROM vault_stats
                    WHERE stat_date >= DATE_SUB(CURDATE(), INTERVAL %s DAY)
                    ORDER BY stat_date DESC, service
                """, (days,))
                daily_stats = cursor.fetchall()
                
                # Últimos accesos
                cursor.execute("""
                    SELECT method, service, kid, success, ip_address, created_at
                    FROM access_logs
                    ORDER BY created_at DESC
                    LIMIT 20
                """)
                recent_access = cursor.fetchall()
                
                return {
                    'total_keys': total_keys,
                    'keys_by_service': keys_by_service,
                    'daily_stats': daily_stats,
                    'recent_access': recent_access,
                    'timestamp': datetime.now().isoformat()
                }
        except Exception as e:
            logger.error(f"❌ Error obteniendo stats: {e}")
            return {'error': str(e)}

# ============================================
# INICIALIZACIÓN
# ============================================

# Crear aplicación Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = Config.SECRET_KEY
CORS(app)  # Permitir CORS para acceso desde cualquier PC

# Inicializar componentes
session_manager = SessionManager()
db_manager = DatabaseManager()

# ============================================
# DECORADOR DE AUTENTICACIÓN
# ============================================

def require_auth(f):
    """
    Decorador para requerir autenticación
    Similar a la verificación de tokens en vaults.py
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        # Obtener datos de la request
        data = request.get_json()
        if not data:
            return jsonify({
                'status_code': 400,
                'message': 'Invalid JSON data'
            }), 400
        
        method = data.get('method')
        params = data.get('params', {})
        token = data.get('token')
        session_id = params.get('session_id') if params else None
        
        token_hash = None
        validated_token = None
        
        # Verificar autenticación
        if session_id:
            # Verificar sesión existente
            validated_token = session_manager.verify_session(session_id)
            if not validated_token:
                logger.warning(f"⚠️ Sesión inválida/expirada: {session_id[:8]}...")
                return jsonify({
                    'status_code': 401,
                    'message': 'Invalid or expired session'
                }), 401
            token_hash = hashlib.sha256(validated_token.encode()).hexdigest()[:16]
            
        elif token:
            # Verificar token directo y crear sesión
            if token not in Config.VALID_TOKENS:
                logger.warning(f"⚠️ Token inválido: {token[:8]}...")
                return jsonify({
                    'status_code': 401,
                    'message': 'Invalid token'
                }), 401
            
            # Crear nueva sesión
            session_id = session_manager.create_session(token)
            validated_token = token
            token_hash = hashlib.sha256(token.encode()).hexdigest()[:16]
            logger.info(f"🔐 Nueva sesión creada con token: {token[:8]}...")
            
        else:
            logger.warning("⚠️ Intento sin autenticación")
            return jsonify({
                'status_code': 401,
                'message': 'Authentication required'
            }), 401
        
        # Pasar datos a la función
        kwargs['auth_token'] = validated_token
        kwargs['token_hash'] = token_hash
        kwargs['session_id'] = session_id
        kwargs['method'] = method
        kwargs['params'] = params
        
        return f(*args, **kwargs)
    
    return decorated

# ============================================
# ENDPOINTS
# ============================================

@app.route('/', methods=['GET'])
def home():
    """Endpoint de bienvenida"""
    return jsonify({
        'name': 'AnotherBigVaultHere',
        'version': '2.0.0',
        'status': 'online',
        'type': 'HTTPAPI',
        'message': '✅ Servidor funcionando 24/7 en la nube',
        'endpoints': {
            '/': 'GET - Información',
            '/health': 'GET - Health check',
            '/stats': 'GET - Estadísticas',
            '/vault': 'POST - API principal (GetKey/InsertKey)',
            '/admin/tokens': 'GET - Listar tokens (solo local)'
        },
        'timestamp': datetime.now().isoformat()
    })

@app.route('/health', methods=['GET'])
def health():
    """Health check para monitoreo"""
    return jsonify({
        'status': 'healthy',
        'database': 'connected' if db_manager.connection else 'disconnected',
        'sessions_active': len(session_manager.sessions),
        'uptime': time.time(),
        'timestamp': datetime.now().isoformat()
    })

@app.route('/stats', methods=['GET'])
def stats():
    """Endpoint público de estadísticas"""
    days = request.args.get('days', 7, type=int)
    stats_data = db_manager.get_stats(days)
    return jsonify(stats_data)

@app.route('/vault', methods=['POST'])
@require_auth
def vault_endpoint(auth_token, token_hash, session_id, method, params):
    """
    ENDPOINT PRINCIPAL
    Implementa el protocolo HTTPAPI que espera VineTrimmer
    """
    
    # Extraer parámetros
    service = params.get('service')
    kid = params.get('kid')
    title = params.get('title')
    key = params.get('key')
    
    # Datos de la request
    ip = request.remote_addr
    user_agent = request.user_agent.string
    
    logger.info(f"📡 [{session_id[:8]}] {method} - {service} - {kid} - IP: {ip}")
    
    # Validar parámetros mínimos
    if not service or not kid:
        logger.warning(f"⚠️ Parámetros incompletos: service={service}, kid={kid}")
        return jsonify({
            'status_code': 400,
            'message': 'Missing required parameters: service and kid'
        }), 400
    
    # Procesar según el método
    if method == 'GetKey':
        # BUSCAR KEY
        key_data = db_manager.get_key(service, kid, title)
        success = key_data is not None
        
        # Registrar acceso
        db_manager.log_access(session_id, token_hash, method, service, kid, success, ip, user_agent)
        db_manager.update_stats(service, method, success)
        
        if success:
            logger.info(f"✅ [{session_id[:8]}] Key encontrada para {service}/{kid}")
            return jsonify({
                'status_code': 200,
                'message': {
                    'keys': [{
                        'kid': kid,
                        'key': key_data['key']
                    }],
                    'session_id': session_id
                }
            })
        else:
            logger.info(f"❌ [{session_id[:8]}] Key NO encontrada para {service}/{kid}")
            return jsonify({
                'status_code': 404,
                'message': {
                    'keys': [],
                    'session_id': session_id
                }
            })
    
    elif method == 'InsertKey':
        # INSERTAR KEY
        if not key:
            return jsonify({
                'status_code': 400,
                'message': 'Missing required parameter: key'
            }), 400
        
        result = db_manager.insert_key(service, kid, key, title)
        success = result in [InsertResult.SUCCESS, InsertResult.ALREADY_EXISTS]
        
        # Registrar acceso
        db_manager.log_access(session_id, token_hash, method, service, kid, success, ip, user_agent)
        db_manager.update_stats(service, method, result == InsertResult.SUCCESS)
        
        if result == InsertResult.SUCCESS:
            logger.info(f"✅ [{session_id[:8]}] Key insertada: {service}/{kid}")
            return jsonify({
                'status_code': 200,
                'message': {
                    'inserted': True,
                    'session_id': session_id
                }
            })
        elif result == InsertResult.ALREADY_EXISTS:
            logger.info(f"ℹ️ [{session_id[:8]}] Key ya existe: {service}/{kid}")
            return jsonify({
                'status_code': 200,
                'message': {
                    'inserted': False,
                    'session_id': session_id
                }
            })
        else:
            logger.error(f"💥 [{session_id[:8]}] Error insertando key: {service}/{kid}")
            return jsonify({
                'status_code': 500,
                'message': {
                    'inserted': False,
                    'error': 'Database error',
                    'session_id': session_id
                }
            })
    
    else:
        # MÉTODO NO SOPORTADO
        logger.warning(f"⚠️ Método desconocido: {method}")
        return jsonify({
            'status_code': 400,
            'message': f'Unknown method: {method}'
        }), 400

@app.route('/admin/tokens', methods=['GET'])
def list_tokens():
    """Endpoint para ver tokens (solo desde localhost o con clave)"""
    # Solo permitir desde localhost o con clave especial
    client_ip = request.remote_addr
    secret = request.args.get('secret')
    
    if client_ip != '127.0.0.1' and secret != os.getenv('ADMIN_SECRET', 'admin123'):
        return jsonify({'error': 'Unauthorized'}), 403
    
    return jsonify({
        'tokens': Config.VALID_TOKENS,
        'sessions_active': len(session_manager.sessions),
        'database': {
            'host': Config.DB_HOST,
            'database': Config.DB_NAME,
            'connected': db_manager.connection is not None
        }
    })

@app.route('/admin/cleanup', methods=['POST'])
def cleanup():
    """Limpieza manual de sesiones expiradas"""
    secret = request.args.get('secret')
    if secret != os.getenv('ADMIN_SECRET', 'admin123'):
        return jsonify({'error': 'Unauthorized'}), 403
    
    # Limpiar sesiones en memoria
    expired = 0
    for sid in list(session_manager.sessions.keys()):
        if time.time() > session_manager.sessions[sid]['expires_at']:
            del session_manager.sessions[sid]
            expired += 1
    
    return jsonify({
        'message': f'Cleaned up {expired} expired sessions',
        'active_sessions': len(session_manager.sessions)
    })

# ============================================
# ERROR HANDLERS
# ============================================

@app.errorhandler(404)
def not_found(e):
    return jsonify({
        'status_code': 404,
        'message': 'Endpoint not found'
    }), 404

@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({
        'status_code': 405,
        'message': 'Method not allowed'
    }), 405

@app.errorhandler(500)
def internal_error(e):
    logger.error(f"💥 Error interno: {e}")
    return jsonify({
        'status_code': 500,
        'message': 'Internal server error'
    }), 500

# ============================================
# INICIO DEL SERVIDOR
# ============================================

if __name__ == '__main__':
    logger.info("=" * 50)
    logger.info("🚀 INICIANDO VAULT SERVER PROFESIONAL v2.0")
    logger.info("=" * 50)
    logger.info(f"📡 Host: {Config.HOST}")
    logger.info(f"🔌 Puerto: {Config.PORT}")
    logger.info(f"🔑 Tokens configurados: {len(Config.VALID_TOKENS)}")
    logger.info(f"💾 Base de datos: {Config.DB_HOST}/{Config.DB_NAME}")
    logger.info(f"📝 Logging: vault.log")
    logger.info("=" * 50)
    
    # Verificar conexión a BD
    if db_manager.connection:
        logger.info("✅ Base de datos lista")
    else:
        logger.error("❌ No se pudo conectar a la base de datos")
    
    # Iniciar servidor
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)