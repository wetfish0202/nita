from dotenv import load_dotenv

load_dotenv()

from flask import Flask
from flask_cors import CORS

from config import Config
from models import db, create_default_users
from routes import register_routes


def create_app():
    app = Flask(__name__, static_folder='static', static_url_path='')

    app.config['SECRET_KEY'] = Config.SECRET_KEY
    app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0
    app.config['SQLALCHEMY_DATABASE_URI'] = Config.SQLALCHEMY_DATABASE_URI
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    CORS(app, origins=Config.ALLOWED_ORIGINS)

    db.init_app(app)

    with app.app_context():
        db.create_all()
        create_default_users()

    register_routes(app)

    return app


app = create_app()


if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
