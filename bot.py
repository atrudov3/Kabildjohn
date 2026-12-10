import asyncio
import logging
import os
import urllib.parse

import aiohttp
from aiohttp import web
from aiogram import Bot, Dispatcher
from aiogram.filters import Command, CommandStart
from aiogram.types import Message

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("osint_bot")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "").strip()
PORT = int(os.getenv("PORT", "10000"))

raw_ids = os.getenv("ALLOWED_USER_IDS", "")
ALLOWED_USER_IDS = {
    int(uid.strip())
    for uid in raw_ids.split(",")
    if uid.strip().isdigit()
}


def is_authorized(message: Message) -> bool:
    if not message.from_user:
        return False
    if not ALLOWED_USER_IDS:
        return False
    return message.from_user.id in ALLOWED_USER_IDS


async def check_hibp_email(email: str) -> str:
    if not HIBP_API_KEY:
        return "API-ключ HIBP не задан (добавьте переменную окружения HIBP_API_KEY на Render)."

    encoded_email = urllib.parse.quote(email)
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{encoded_email}?truncateResponse=false"
    headers = {
        "hibp-api-key": HIBP_API_KEY,
        "user-agent": "Personal-OSINT-Audit-Bot",
    }

    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, timeout=15) as resp:
                if resp.status == 404:
                    return f"По адресу {email} утечек в базе HIBP не найдено."
                if resp.status == 401:
                    return "Ошибка HIBP API: неверный ключ HIBP_API_KEY."
                if resp.status == 429:
                    return "Превышен лимит запросов HIBP API. Попробуйте чуть позже."
                if resp.status == 200:
                    breaches = await resp.json()
                    lines = [f"Найдено утечек для {email}: {len(breaches)}"]
                    for b in breaches[:15]:
                        name = b.get("Title") or b.get("Name", "Unknown")
                        date = b.get("BreachDate", "дата неизвестна")
                        classes = ", ".join(b.get("DataClasses", [])[:5])
                        lines.append(f"- {name} ({date}): {classes}")
                    if len(breaches) > 15:
                        lines.append(f"... и ещё {len(breaches) - 15}")
                    return "\n".join(lines)
                return f"Ошибка HIBP API: HTTP {resp.status}"
    except Exception as exc:
        logger.exception("HIBP check failed")
        return f"Не удалось выполнить запрос к HIBP: {exc}"


async def check_rdap_domain(domain: str) -> str:
    encoded_domain = urllib.parse.quote(domain.lower())
    url = f"https://rdap.org/domain/{encoded_domain}"

    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=15) as resp:
                if resp.status == 404:
                    return f"Домен {domain} не найден в RDAP."
                if resp.status != 200:
                    return f"Ошибка RDAP: HTTP {resp.status}"

                data = await resp.json()
                statuses = ", ".join(data.get("status", [])) or "нет данных"
                events = {
                    e.get("eventAction"): e.get("eventDate")
                    for e in data.get("events", [])
                }
                reg_date = events.get("registration", "неизвестно")
                exp_date = events.get("expiration", "неизвестно")
                return (
                    f"Домен: {data.get('ldhName', domain)}\n"
                    f"Статус: {statuses}\n"
                    f"Регистрация: {reg_date}\n"
                    f"Истекает: {exp_date}"
                )
    except Exception as exc:
        logger.exception("RDAP check failed")
        return f"Не удалось выполнить запрос к RDAP: {exc}"


async def check_ip_info(ip_addr: str) -> str:
    encoded_ip = urllib.parse.quote(ip_addr)
    url = f"http://ip-api.com/json/{encoded_ip}?fields=status,message,country,city,isp,org,as,query"

    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=15) as resp:
                if resp.status != 200:
                    return f"Ошибка IP API: HTTP {resp.status}"
                data = await resp.json()
                if data.get("status") != "success":
                    return f"Не удалось проверить IP: {data.get('message', 'ошибка')}"
                return (
                    f"IP: {data.get('query', ip_addr)}\n"
                    f"Страна: {data.get('country', 'неизвестно')}\n"
                    f"Город: {data.get('city', 'неизвестно')}\n"
                    f"Провайдер (ISP): {data.get('isp', 'неизвестно')}\n"
                    f"Организация: {data.get('org', 'неизвестно')}\n"
                    f"AS: {data.get('as', 'неизвестно')}"
                )
    except Exception as exc:
        logger.exception("IP check failed")
        return f"Не удалось выполнить проверку IP: {exc}"


async def check_github_user(username: str) -> str:
    encoded_user = urllib.parse.quote(username)
    url = f"https://api.github.com/users/{encoded_user}"
    headers = {"Accept": "application/vnd.github+json"}

    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, timeout=15) as resp:
                if resp.status == 404:
                    return f"Профиль GitHub @{username} не найден."
                if resp.status != 200:
                    return f"Ошибка GitHub API: HTTP {resp.status}"

                data = await resp.json()
                return (
                    f"GitHub: {data.get('login')}\n"
                    f"Имя: {data.get('name') or 'не указано'}\n"
                    f"Публичных репозиториев: {data.get('public_repos', 0)}\n"
                    f"Создан: {data.get('created_at', 'неизвестно')}\n"
                    f"Ссылка: {data.get('html_url', '')}"
                )
    except Exception as exc:
        logger.exception("GitHub check failed")
        return f"Не удалось выполнить запрос к GitHub: {exc}"


dp = Dispatcher()


@dp.message(CommandStart())
async def cmd_start(message: Message) -> None:
    if not is_authorized(message):
        uid = message.from_user.id if message.from_user else "unknown"
        await message.answer(
            f"Доступ запрещён.\nВаш Telegram ID: {uid}\n"
            "Добавьте его в переменную окружения ALLOWED_USER_IDS на Render."
        )
        return

    await message.answer(
        "Доступные команды для самопроверки:\n"
        "/email user@example.com — проверка почты в утечках (HIBP)\n"
        "/domain example.com — открытые данные о домене (RDAP)\n"
        "/ip 8.8.8.8 — открытая информация об IP-адресе\n"
        "/user username — проверка никнейма в открытых источниках (GitHub)"
    )


@dp.message(Command("email"))
async def cmd_email(message: Message) -> None:
    if not is_authorized(message):
        return
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer("Укажите email: /email user@example.com")
        return
    result = await check_hibp_email(parts[1].strip())
    await message.answer(result)


@dp.message(Command("domain"))
async def cmd_domain(message: Message) -> None:
    if not is_authorized(message):
        return
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer("Укажите домен: /domain example.com")
        return
    result = await check_rdap_domain(parts[1].strip())
    await message.answer(result)


@dp.message(Command("ip"))
async def cmd_ip(message: Message) -> None:
    if not is_authorized(message):
        return
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer("Укажите IP: /ip 8.8.8.8")
        return
    result = await check_ip_info(parts[1].strip())
    await message.answer(result)


@dp.message(Command("user"))
async def cmd_user(message: Message) -> None:
    if not is_authorized(message):
        return
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) < 2:
        await message.answer("Укажите username: /user octocat")
        return
    result = await check_github_user(parts[1].strip())
    await message.answer(result)


async def health_handler(_request: web.Request) -> web.Response:
    return web.Response(text="OK")


async def start_health_server() -> web.AppRunner:
    app = web.Application()
    app.router.add_get("/", health_handler)
    app.router.add_get("/health", health_handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host="0.0.0.0", port=PORT)
    await site.start()
    logger.info("Health server listening on port %s", PORT)
    return runner


async def main() -> None:
    if not BOT_TOKEN:
        raise RuntimeError("Не задана переменная окружения BOT_TOKEN")

    bot = Bot(token=BOT_TOKEN)
    runner = await start_health_server()
    try:
        logger.info("Starting Telegram bot polling...")
        await dp.start_polling(bot)
    finally:
        await runner.cleanup()
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
