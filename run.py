"""本地开发入口：python run.py（容器内用 gunicorn 跑 app.web:app）。"""
from app.web import app

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
