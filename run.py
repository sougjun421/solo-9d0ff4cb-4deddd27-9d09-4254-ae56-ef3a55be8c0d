"""本地开发入口：python run.py（容器内用 gunicorn 跑 app.web:app）。"""
from app.web import app

if __name__ == "__main__":
    # 多线程：慢下载流式发送期间仍可并发处理轮换/控制请求（与容器内
    # gunicorn -w 1 --threads 8 的单进程多线程模型一致）。
    app.run(host="0.0.0.0", port=8000, threaded=True)
