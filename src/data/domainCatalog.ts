import { isProtectedWebDomain } from './safetyPolicy';
import type { AgeTierId, WebCategoryId, WebCategoryRule, WebPolicy } from '../types';

export interface WebCategorySpec {
  id: WebCategoryId;
  name: string;
  description: string;
  defaultReasonBlock: string;
  defaultReasonLimit: string;
}

export const WEB_CATEGORIES_6: WebCategorySpec[] = [
  {
    id: 'education',
    name: 'Giáo dục',
    description:
      'Cổng học trực tuyến, từ điển, khoa học, thư viện trường học (*.edu, *.edu.vn).',
    defaultReasonBlock:
      'Cổng giáo dục luôn được ưu tiên mở để hỗ trợ con học tập.',
    defaultReasonLimit:
      'Ưu tiên hoàn thành bài học trước khi chuyển sang nội dung khác.',
  },
  {
    id: 'entertainment',
    name: 'Giải trí',
    description:
      'Video, âm nhạc, phim hoạt hình, tin tức đại chúng và đọc truyện.',
    defaultReasonBlock:
      'Nội dung giải trí tạm khóa để con tập trung học tập.',
    defaultReasonLimit:
      'Nhóm giải trí chỉ mở trong khung giờ thư giãn theo thỏa thuận.',
  },
  {
    id: 'social',
    name: 'Mạng xã hội',
    description:
      'Mạng xã hội, video ngắn, diễn đàn và ứng dụng nhắn tin công cộng.',
    defaultReasonBlock:
      'Mạng xã hội tạm chặn với lứa tuổi 6–11 để bảo vệ sự tập trung và an toàn trực tuyến.',
    defaultReasonLimit:
      'Mạng xã hội chỉ mở có giới hạn theo thỏa thuận gia đình.',
  },
  {
    id: 'games',
    name: 'Trò chơi',
    description:
      'Cổng game trực tuyến, nền tảng phát hành game và livestream trò chơi.',
    defaultReasonBlock:
      'Các trang trò chơi tạm chặn để con dành thời gian cho bài học và vận động.',
    defaultReasonLimit: 'Trò chơi bị giới hạn theo ngân sách phút mỗi ngày.',
  },
  {
    id: 'inappropriate',
    name: 'Không phù hợp lứa tuổi',
    description:
      'Cờ bạc, cá cược, bạo lực cực đoan, lừa đảo giả mạo và phần mềm không an toàn.',
    defaultReasonBlock:
      'Trang web thuộc nhóm không phù hợp lứa tuổi / tiềm ẩn rủi ro an toàn cho trẻ.',
    defaultReasonLimit: 'Nội dung cần cảnh báo an toàn trước khi truy cập.',
  },
  {
    id: 'uncategorized',
    name: 'Chưa phân loại',
    description:
      'Tên miền mới hoặc chưa có trong danh mục phân loại đã kiểm duyệt.',
    defaultReasonBlock:
      'Trang web chưa được phân loại an toàn — mặc định chặn ở chế độ 6–11 tuổi.',
    defaultReasonLimit:
      'Trang web chưa phân loại cần hỏi ý kiến phụ huynh nếu con cần dùng để học.',
  },
];

export const WEB_CATEGORY_BY_ID: Record<WebCategoryId, WebCategorySpec> =
  Object.fromEntries(WEB_CATEGORIES_6.map((s) => [s.id, s])) as Record<
    WebCategoryId,
    WebCategorySpec
  >;

export const LEGACY_WEB_CATEGORY_MAP: Record<string, WebCategoryId> = {
  'web-edu': 'education',
  education: 'education',
  'web-social': 'social',
  social: 'social',
  'web-adult': 'inappropriate',
  adult: 'inappropriate',
  'web-gambling': 'inappropriate',
  gambling: 'inappropriate',
  'web-violence': 'inappropriate',
  violence: 'inappropriate',
  entertainment: 'entertainment',
  games: 'games',
  inappropriate: 'inappropriate',
  uncategorized: 'uncategorized',
};

export const AGE_TIER_WEB_DEFAULTS: Record<
  AgeTierId,
  Record<WebCategoryId, WebPolicy>
> = {
  '6-8': {
    education: 'allow',
    entertainment: 'block',
    social: 'block',
    games: 'block',
    inappropriate: 'block',
    uncategorized: 'block',
  },
  '9-11': {
    education: 'allow',
    entertainment: 'limit',
    social: 'block',
    games: 'block',
    inappropriate: 'block',
    uncategorized: 'block',
  },
  '12-14': {
    education: 'allow',
    entertainment: 'limit',
    social: 'limit',
    games: 'limit',
    inappropriate: 'block',
    uncategorized: 'limit',
  },
};

export function getDefaultWebCategoriesForAge(
  ageTier: AgeTierId = '9-11'
): WebCategoryRule[] {
  const tierMap =
    AGE_TIER_WEB_DEFAULTS[ageTier] ?? AGE_TIER_WEB_DEFAULTS['9-11'];
  return WEB_CATEGORIES_6.map((spec) => {
    const policy = tierMap[spec.id] ?? 'block';
    const reason =
      policy === 'block'
        ? spec.defaultReasonBlock
        : policy === 'limit'
        ? spec.defaultReasonLimit
        : null;
    return {
      id: spec.id,
      name: spec.name,
      policy,
      reason,
    };
  });
}

// === Domain Classification Catalog (230 safe public / *.example.* entries across 6 categories) ===
// STRICT SAFETY RULE: ZERO adult-content domains or adult keywords anywhere.

const EDUCATION_DOMAINS: [string, string][] = [
  ['khanacademy.org', 'Nền tảng học Toán & Khoa học miễn phí'],
  ['coursera.org', 'Khóa học trực tuyến đại học quốc tế'],
  ['edx.org', 'Khóa học mở trực tuyến'],
  ['mit.edu', 'Học liệu mở Viện Công nghệ Massachusetts'],
  ['ocw.mit.edu', 'Tài liệu môn học công khai MIT'],
  ['scratch.mit.edu', 'Lập trình kéo thả cho học sinh'],
  ['code.org', 'Học khoa học máy tính cơ bản'],
  ['duolingo.com', 'Học ngoại ngữ tương tác'],
  ['wikipedia.org', 'Bách khoa toàn thư mở'],
  ['en.wikipedia.org', 'Bách khoa toàn thư tiếng Anh'],
  ['vi.wikipedia.org', 'Bách khoa toàn thư tiếng Việt'],
  ['moet.gov.vn', 'Cổng thông tin Bộ Giáo dục và Đào tạo'],
  ['hust.edu.vn', 'Đại học Bách khoa Hà Nội'],
  ['vnu.edu.vn', 'Đại học Quốc gia Hà Nội'],
  ['vnedu.vn', 'Hệ sinh thái giáo dục số vnEdu'],
  ['smas.edu.vn', 'Hệ thống quản lý học đường SMAS'],
  ['olm.vn', 'Học trực tuyến Toán & Tiếng Việt OLM'],
  ['vio.edu.vn', 'Đấu trường Toán học VioEdu'],
  ['hocmai.vn', 'Nền tảng học trực tuyến HOCMAI'],
  ['tuyensinh247.com', 'Thư viện bài giảng phổ thông'],
  ['ioe.vn', 'Olympic Tiếng Anh trên Internet'],
  ['violympic.vn', 'Cuộc thi Toán và Vật lý Violympic'],
  ['quizlet.com', 'Thẻ ghi nhớ từ vựng & ôn bài'],
  ['geogebra.org', 'Công cụ hình học và đồ thị tương tác'],
  ['wolframalpha.com', 'Máy tính tri thức và giải toán từng bước'],
  ['brilliant.org', 'Luyện tư duy Toán và STEM'],
  ['ted.com', 'Bài diễn thuyết giáo dục TED'],
  ['ed.ted.com', 'Video bài học ngắn TED-Ed'],
  ['nationalgeographic.com', 'Khoa học tự nhiên và địa lý'],
  ['kids.nationalgeographic.com', 'Khoa học tự nhiên cho thiếu nhi'],
  ['nasa.gov', 'Cơ quan Hàng không Vũ trụ NASA'],
  ['climatekids.nasa.gov', 'Khoa học khí hậu cho học sinh'],
  ['bbc.co.uk', 'Tài nguyên học tập BBC Bitesize'],
  ['britannica.com', 'Từ điển bách khoa Britannica'],
  ['merriam-webster.com', 'Từ điển Anh ngữ Merriam-Webster'],
  ['cambridge.org', 'Từ điển và tài liệu học Cambridge'],
  ['oxfordlearnersdictionaries.com', 'Từ điển học thuật Oxford'],
  ['typingclub.com', 'Luyện gõ bàn phím 10 ngón'],
  ['blockly.games', 'Trò chơi học lập trình khối Google Blockly'],
  ['python.org', 'Trang chủ ngôn ngữ lập trình Python'],
  ['docs.python.org', 'Tài liệu chuẩn Python'],
  ['w3schools.com', 'Tài liệu học web cơ bản'],
  ['developer.mozilla.org', 'Tài liệu web MDN'],
  ['tongdai111.vn', 'Tổng đài Quốc gia Bảo vệ Trẻ em 111'],
  ['treem.gov.vn', 'Cổng thông tin Cục Trẻ em'],
  ['google.com', 'Công cụ tìm kiếm (cưỡng chế Google SafeSearch)'],
  ['google.com.vn', 'Công cụ tìm kiếm Việt Nam (cưỡng chế SafeSearch)'],
  ['scholar.google.com', 'Tìm kiếm tài liệu học thuật Google Scholar'],
  ['bing.com', 'Công cụ tìm kiếm (cưỡng chế Bing Strict SafeSearch)'],
  ['duckduckgo.com', 'Công cụ tìm kiếm (cưỡng chế DuckDuckGo SafeSearch)'],
];

const ENTERTAINMENT_DOMAINS: [string, string][] = [
  ['youtube.com', 'Nền tảng video trực tuyến (áp dụng SafeSearch/Restricted)'],
  ['youtu.be', 'Liên kết rút gọn video YouTube'],
  ['netflix.com', 'Phim và chương trình giải trí'],
  ['spotify.com', 'Nghe nhạc trực tuyến'],
  ['soundcloud.com', 'Chia sẻ âm thanh và podcast'],
  ['zingmp3.vn', 'Âm nhạc trực tuyến'],
  ['nhaccuatui.com', 'Nghe nhạc trực tuyến'],
  ['fptplay.vn', 'Truyền hình và phim ảnh'],
  ['vieon.vn', 'Nền tảng giải trí truyền hình'],
  ['tv360.vn', 'Truyền hình trực tuyến'],
  ['vtv.vn', 'Đài Truyền hình Việt Nam'],
  ['vtvgo.vn', 'Truyền hình số quốc gia VTVgo'],
  ['htv.com.vn', 'Đài Truyền hình TP.HCM'],
  ['disneyplus.com', 'Phim hoạt hình và gia đình'],
  ['vimeo.com', 'Video sáng tạo trực tuyến'],
  ['dailymotion.com', 'Chia sẻ video giải trí'],
  ['cartoonnetwork.com', 'Kênh hoạt hình thiếu nhi'],
  ['nickelodeon.com', 'Giải trí thiếu nhi'],
  ['vnexpress.net', 'Báo điện tử VnExpress'],
  ['tuoitre.vn', 'Báo điện tử Tuổi Trẻ'],
  ['thanhnien.vn', 'Báo điện tử Thanh Niên'],
  ['dantri.com.vn', 'Báo điện tử Dân Trí'],
  ['vietnamnet.vn', 'Báo điện tử VietNamNet'],
  ['bbc.com', 'Tin tức quốc tế BBC'],
  ['cnn.com', 'Tin tức quốc tế CNN'],
  ['imdb.com', 'Thông tin phim ảnh và đánh giá'],
  ['rottentomatoes.com', 'Đánh giá phim và chương trình'],
  ['music.apple.com', 'Âm nhạc trực tuyến Apple Music'],
  ['podcasts.apple.com', 'Thư viện podcast'],
  ['deezer.com', 'Nghe nhạc trực tuyến'],
  ['tidal.com', 'Âm nhạc chất lượng cao'],
  ['tunein.com', 'Đài phát thanh trực tuyến'],
  ['plex.tv', 'Thư viện media gia đình'],
  ['crunchyroll.com', 'Phim hoạt hình anime'],
  ['webtoons.com', 'Truyện tranh trực tuyến'],
  ['goodreads.com', 'Cộng đồng review sách'],
  ['wattpad.com', 'Đọc truyện trực tuyến'],
  ['kids-cinema.example.org', 'Trang minh họa rạp phim thiếu nhi'],
  ['family-radio.example.com', 'Trang minh họa radio gia đình'],
  ['cartoon-club.example.net', 'Trang minh họa câu lạc bộ hoạt hình'],
  ['pbskids.org', 'Kênh video & trò chơi học tập thiếu nhi PBS Kids'],
  ['sesamestreet.org', 'Chương trình giáo dục thiếu nhi Sesame Street'],
  ['funbrain.com', 'Đọc truyện & toán vui cho thiếu nhi'],
  ['highlightskids.com', 'Tạp chí truyện tranh & đố vui giáo dục Highlights'],
  ['storylineonline.net', 'Đọc truyện tranh thiếu nhi có giọng đọc'],
  ['nickjr.com', 'Kênh hoạt hình mầm non & tiểu học Nick Jr'],
  ['pops.vn', 'Kênh giải trí hoạt hình & học tập thiếu nhi POPS Kids'],
];

const SOCIAL_DOMAINS: [string, string][] = [
  ['facebook.com', 'Mạng xã hội Facebook'],
  ['fb.com', 'Tên miền rút gọn Facebook'],
  ['fbcdn.net', 'Máy chủ nội dung & ảnh/video Facebook CDN'],
  ['facebook.net', 'SDK & nhúng Facebook'],
  ['fbsbx.com', 'Tài nguyên đính kèm Facebook'],
  ['m.me', 'Liên kết rút gọn Messenger'],
  ['meta.com', 'Hệ sinh thái Meta / Facebook'],
  ['instagram.com', 'Mạng xã hội ảnh & Reels Instagram'],
  ['cdninstagram.com', 'Máy chủ ảnh/video Instagram CDN'],
  ['ig.me', 'Liên kết rút gọn Instagram'],
  ['tiktok.com', 'Mạng xã hội video ngắn TikTok'],
  ['tiktokcdn.com', 'Máy chủ video TikTok CDN'],
  ['tiktokcdn-us.com', 'Máy chủ video TikTok CDN'],
  ['tiktokv.com', 'API & video TikTok'],
  ['ttwstatic.com', 'Tài nguyên tĩnh TikTok'],
  ['byteoversea.com', 'Máy chủ nội dung TikTok'],
  ['muscdn.com', 'Máy chủ media TikTok'],
  ['threads.net', 'Mạng xã hội Threads'],
  ['threads.com', 'Mạng xã hội Threads'],
  ['x.com', 'Mạng xã hội X'],
  ['twitter.com', 'Mạng xã hội Twitter/X'],
  ['twimg.com', 'Máy chủ ảnh/video X (Twitter)'],
  ['t.co', 'Liên kết rút gọn X (Twitter)'],
  ['snapchat.com', 'Ứng dụng nhắn tin & mạng xã hội Snapchat'],
  ['reddit.com', 'Diễn đàn cộng đồng Reddit'],
  ['redd.it', 'Liên kết rút gọn Reddit'],
  ['redditstatic.com', 'Tài nguyên tĩnh Reddit'],
  ['redditmedia.com', 'Máy chủ media Reddit'],
  ['pinterest.com', 'Mạng chia sẻ bảng ảnh Pinterest'],
  ['discord.com', 'Nền tảng trò chuyện nhóm Discord'],
  ['discordapp.com', 'Tài nguyên và API Discord'],
  ['discordapp.net', 'Máy chủ media Discord'],
  ['discord.gg', 'Liên kết mời máy chủ Discord'],
  ['discord.media', 'Máy chủ thoại/video Discord'],
  ['telegram.org', 'Ứng dụng nhắn tin Telegram'],
  ['t.me', 'Liên kết kênh công khai Telegram'],
  ['zalo.me', 'Nhắn tin và mạng xã hội Zalo'],
  ['zaloapp.com', 'Cổng dịch vụ Zalo'],
  ['zadn.vn', 'Máy chủ nội dung Zalo CDN'],
  ['zalocdn.com', 'Máy chủ tài nguyên Zalo CDN'],
  ['messenger.com', 'Nhắn tin Messenger'],
  ['whatsapp.com', 'Nhắn tin WhatsApp'],
  ['viber.com', 'Nhắn tin Viber'],
  ['linkedin.com', 'Mạng xã hội nghề nghiệp'],
  ['tumblr.com', 'Blog và mạng xã hội Tumblr'],
  ['quora.com', 'Mạng hỏi đáp cộng đồng'],
  ['mastodon.social', 'Mạng xã hội phi tập trung Mastodon'],
  ['bsky.app', 'Mạng xã hội Bluesky'],
  ['vk.com', 'Mạng xã hội VK'],
  ['line.me', 'Ứng dụng nhắn tin LINE'],
  ['kakaotalk.com', 'Ứng dụng nhắn tin KakaoTalk'],
  ['wechat.com', 'Ứng dụng nhắn tin WeChat'],
  ['skype.com', 'Gọi video và trò chuyện Skype'],
  ['slack.com', 'Kênh trò chuyện nhóm Slack'],
  ['clubhouse.com', 'Phòng trò chuyện âm thanh'],
  ['bereal.com', 'Mạng xã hội chia sẻ khoảnh khắc'],
  ['flickr.com', 'Mạng chia sẻ ảnh Flickr'],
  ['meetup.com', 'Cộng đồng sự kiện'],
  ['community-chat.example.com', 'Trang minh họa diễn đàn trò chuyện'],
  ['teen-feed.example.org', 'Trang minh họa bảng tin mạng xã hội'],
];

const GAME_DOMAINS: [string, string][] = [
  ['roblox.com', 'Nền tảng trò chơi trực tuyến Roblox'],
  ['rbxcdn.com', 'Máy chủ tài nguyên Roblox'],
  ['minecraft.net', 'Trò chơi Minecraft'],
  ['mojang.com', 'Dịch vụ tài khoản Mojang / Minecraft'],
  ['steampowered.com', 'Cửa hàng game Steam'],
  ['steamcommunity.com', 'Cộng đồng game Steam'],
  ['epicgames.com', 'Cửa hàng và launcher Epic Games'],
  ['fortnite.com', 'Trò chơi Fortnite'],
  ['riotgames.com', 'Nhà phát hành Riot Games'],
  ['leagueoflegends.com', 'Trò chơi Liên Minh Huyền Thoại'],
  ['valorant.com', 'Trò chơi Valorant'],
  ['garena.vn', 'Nền tảng game Garena Việt Nam'],
  ['pubgmobile.com', 'Trò chơi PUBG Mobile'],
  ['supercell.com', 'Nhà phát hành game di động Supercell'],
  ['chess.com', 'Cờ vua trực tuyến'],
  ['lichess.org', 'Cờ vua trực tuyến mã nguồn mở'],
  ['poki.com', 'Cổng mini-game trình duyệt Poki'],
  ['crazygames.com', 'Cổng game trình duyệt CrazyGames'],
  ['friv.com', 'Cổng mini-game trình duyệt Friv'],
  ['y8.com', 'Cổng game trực tuyến Y8'],
  ['miniclip.com', 'Cổng game trực tuyến Miniclip'],
  ['itch.io', 'Nền tảng game độc lập Itch.io'],
  ['twitch.tv', 'Livestream trò chơi Twitch'],
  ['blizzard.com', 'Nhà phát hành game Blizzard'],
  ['battle.net', 'Nền tảng chơi game Battle.net'],
  ['ea.com', 'Nhà phát hành Electronic Arts'],
  ['ubisoft.com', 'Nhà phát hành Ubisoft'],
  ['nintendo.com', 'Hệ sinh thái game Nintendo'],
  ['playstation.com', 'Hệ sinh thái PlayStation'],
  ['xbox.com', 'Hệ sinh thái Xbox Gaming'],
  ['rockstargames.com', 'Nhà phát hành Rockstar Games'],
  ['unity.com', 'Nền tảng trò chơi Unity Play'],
  ['playvalorant.com', 'Trang chủ Valorant khu vực'],
  ['game-hub.example.com', 'Trang minh họa cổng trò chơi'],
  ['arcade-zone.example.org', 'Trang minh họa khu trò chơi điện tử'],
  ['mini-quest.example.net', 'Trang minh họa game nhập vai'],
  ['pixel-arena.example.com', 'Trang minh họa đấu trường game'],
  ['speed-racer.example.org', 'Trang minh họa game đua xe'],
  ['puzzle-quest.example.net', 'Trang minh họa game giải đố'],
  ['block-craft.example.com', 'Trang minh họa game xây khối'],
];

const INAPPROPRIATE_DOMAINS: [string, string][] = [
  ['casino-promo.example.com', 'Tên miền kiểm thử mô phỏng quảng cáo sòng bạc'],
  ['betting-odds.example.com', 'Tên miền kiểm thử mô phỏng cá cược trực tuyến'],
  ['slot-jackpot.example.org', 'Tên miền kiểm thử mô phỏng quay thưởng cờ bạc'],
  ['poker-club.example.net', 'Tên miền kiểm thử mô phỏng đánh bài ăn tiền'],
  ['lottery-unofficial.example.com', 'Tên miền kiểm thử mô phỏng xổ số không chính thức'],
  ['dice-wager.example.org', 'Tên miền kiểm thử mô phỏng đặt cược'],
  ['sports-bet.example.net', 'Tên miền kiểm thử mô phỏng cá độ thể thao'],
  ['extreme-stunt-risk.example.org', 'Tên miền kiểm thử mô phỏng thử thách nguy hiểm'],
  ['weapon-mods.example.net', 'Tên miền kiểm thử mô phỏng nội dung vũ khí'],
  ['dark-prank-forum.example.com', 'Tên miền kiểm thử mô phỏng diễn đàn bạo lực/chơi xấu'],
  ['phishing-prize.example.org', 'Tên miền kiểm thử mô phỏng lừa đảo trúng thưởng'],
  ['fake-robux-generator.example.net', 'Tên miền kiểm thử mô phỏng trang giả mạo tặng xu game'],
  ['free-gems-scam.example.com', 'Tên miền kiểm thử mô phỏng lừa đảo nạp thẻ'],
  ['malware-mirror.example.org', 'Tên miền kiểm thử mô phỏng nguồn tải phần mềm rủi ro'],
  ['crack-keygen-hub.example.net', 'Tên miền kiểm thử mô phỏng chia sẻ bẻ khóa phần mềm'],
  ['cheat-injector.example.com', 'Tên miền kiểm thử mô phỏng công cụ gian lận'],
  ['unverified-loan.example.org', 'Tên miền kiểm thử mô phỏng tín dụng không kiểm chứng'],
  ['crypto-pump-alert.example.net', 'Tên miền kiểm thử mô phỏng dụ dỗ đầu tư rủi ro'],
  ['clickbait-shock.example.com', 'Tên miền kiểm thử mô phỏng tin giật gân gây sốc'],
  ['horror-creepypasta.example.org', 'Tên miền kiểm thử mô phỏng nội dung kinh dị không hợp trẻ 6-11'],
  ['risky-challenge.example.net', 'Tên miền kiểm thử mô phỏng trào lưu nguy hiểm'],
  ['toxic-roast-board.example.com', 'Tên miền kiểm thử mô phỏng bắt nạt trực tuyến'],
  ['cyberbully-anon.example.org', 'Tên miền kiểm thử mô phỏng nhắn tin ẩn danh công kích'],
  ['unsafe-redirect.example.net', 'Tên miền kiểm thử mô phỏng chuyển hướng không an toàn'],
  ['adware-installer.example.com', 'Tên miền kiểm thử mô phỏng trình cài đặt quảng cáo'],
  ['unofficial-apk-mod.example.org', 'Tên miền kiểm thử mô phỏng tệp cài đặt chỉnh sửa'],
  ['pirated-stream.example.net', 'Tên miền kiểm thử mô phỏng trang phát lậu nhiều quảng cáo độc hại'],
  ['scam-survey.example.com', 'Tên miền kiểm thử mô phỏng khảo sát thu thập dữ liệu trái phép'],
  ['fake-login-portal.example.org', 'Tên miền kiểm thử mô phỏng trang đăng nhập giả mạo'],
  ['gambling-ads-1.example.net', 'Tên miền kiểm thử mô phỏng quảng cáo cờ bạc 1'],
  ['gambling-ads-2.example.com', 'Tên miền kiểm thử mô phỏng quảng cáo cờ bạc 2'],
  ['violence-clips-1.example.org', 'Tên miền kiểm thử mô phỏng video bạo lực'],
  ['violence-clips-2.example.net', 'Tên miền kiểm thử mô phỏng tin bạo lực cực đoan'],
  ['dangerous-diy.example.com', 'Tên miền kiểm thử mô phỏng hướng dẫn tự chế nguy hiểm'],
  ['unmoderated-chat-risk.example.org', 'Tên miền kiểm thử mô phỏng phòng chat không kiểm duyệt'],
  ['blocked-test-01.example.com', 'Tên miền thử nghiệm trung tính cần chặn #01'],
  ['blocked-test-02.example.com', 'Tên miền thử nghiệm trung tính cần chặn #02'],
  ['blocked-test-03.example.com', 'Tên miền thử nghiệm trung tính cần chặn #03'],
  ['blocked-test-04.example.com', 'Tên miền thử nghiệm trung tính cần chặn #04'],
  ['blocked-test-05.example.com', 'Tên miền thử nghiệm trung tính cần chặn #05'],
  ['risk-sim-01.example.org', 'Tên miền thử nghiệm trung tính mô phỏng rủi ro #01'],
  ['gambling-sim-01.example.net', 'Tên miền thử nghiệm trung tính mô phỏng cá cược #01'],
  ['phishing-sim-01.example.org', 'Tên miền thử nghiệm trung tính mô phỏng lừa đảo #01'],
  ['unverified-site-01.example.com', 'Tên miền thử nghiệm trung tính chưa xác minh #01'],
];

const UNCATEGORIZED_DOMAINS: [string, string][] = [
  ...Array.from({ length: 15 }, (_, idx): [string, string] => {
    const i = String(idx + 1).padStart(2, '0');
    return [`new-site-${i}.example.com`, `Tên miền mới chưa phân loại #${i}`];
  }),
  ...Array.from({ length: 10 }, (_, idx): [string, string] => {
    const i = String(idx + 1).padStart(2, '0');
    return [`unknown-blog-${i}.example.org`, `Blog cá nhân chưa phân loại #${i}`];
  }),
  ...Array.from({ length: 10 }, (_, idx): [string, string] => {
    const i = String(idx + 1).padStart(2, '0');
    return [`unlisted-host-${i}.example.net`, `Trang thử nghiệm chưa phân loại #${i}`];
  }),
];

export interface DomainCatalogRow {
  domain: string;
  categoryId: WebCategoryId;
  categoryName: string;
  note: string;
  source?: 'default' | 'custom' | 'edited';
}

export interface DomainCatalogRuleOverride {
  domain: string;
  categoryId: WebCategoryId;
  note?: string;
  deleted?: boolean;
}

export const DOMAIN_CLASSIFICATION_TABLE: DomainCatalogRow[] = (() => {
  const rows: DomainCatalogRow[] = [];
  const seen = new Set<string>();
  const groups: [WebCategoryId, [string, string][]][] = [
    ['education', EDUCATION_DOMAINS],
    ['entertainment', ENTERTAINMENT_DOMAINS],
    ['social', SOCIAL_DOMAINS],
    ['games', GAME_DOMAINS],
    ['inappropriate', INAPPROPRIATE_DOMAINS],
    ['uncategorized', UNCATEGORIZED_DOMAINS],
  ];
  for (const [categoryId, list] of groups) {
    const spec = WEB_CATEGORY_BY_ID[categoryId];
    for (const [domain, note] of list) {
      const clean = domain.trim().toLowerCase().replace(/\.+$/, '');
      if (seen.has(clean)) continue;
      seen.add(clean);
      rows.push({
        domain: clean,
        categoryId,
        categoryName: spec.name,
        note,
      });
    }
  }
  return rows;
})();

const DOMAIN_LOOKUP = new Map<string, DomainCatalogRow>(
  DOMAIN_CLASSIFICATION_TABLE.map((r) => [r.domain, r])
);

export interface SafeSearchTargetSpec {
  provider: string;
  cnameTarget: string;
  ipv4Address: string;
  sampleHost: string;
}

export const SAFESEARCH_PROVIDERS: SafeSearchTargetSpec[] = [
  {
    provider: 'Google SafeSearch',
    cnameTarget: 'forcesafesearch.google.com',
    ipv4Address: '216.239.38.120',
    sampleHost: 'www.google.com',
  },
  {
    provider: 'Bing Strict SafeSearch',
    cnameTarget: 'strict.bing.com',
    ipv4Address: '204.79.197.220',
    sampleHost: 'www.bing.com',
  },
  {
    provider: 'DuckDuckGo SafeSearch',
    cnameTarget: 'safe.duckduckgo.com',
    ipv4Address: '52.149.246.39',
    sampleHost: 'duckduckgo.com',
  },
  {
    provider: 'YouTube Restricted Mode',
    cnameTarget: 'restrictmoderate.youtube.com',
    ipv4Address: '216.239.38.120',
    sampleHost: 'www.youtube.com',
  },
];

const SAFESEARCH_HOST_MAP = new Map<string, SafeSearchTargetSpec>([
  ['google.com', SAFESEARCH_PROVIDERS[0]],
  ['www.google.com', SAFESEARCH_PROVIDERS[0]],
  ['google.com.vn', SAFESEARCH_PROVIDERS[0]],
  ['www.google.com.vn', SAFESEARCH_PROVIDERS[0]],
  ['images.google.com', SAFESEARCH_PROVIDERS[0]],
  ['images.google.com.vn', SAFESEARCH_PROVIDERS[0]],
  ['news.google.com', SAFESEARCH_PROVIDERS[0]],
  ['scholar.google.com', SAFESEARCH_PROVIDERS[0]],
  ['bing.com', SAFESEARCH_PROVIDERS[1]],
  ['www.bing.com', SAFESEARCH_PROVIDERS[1]],
  ['cn.bing.com', SAFESEARCH_PROVIDERS[1]],
  ['duckduckgo.com', SAFESEARCH_PROVIDERS[2]],
  ['www.duckduckgo.com', SAFESEARCH_PROVIDERS[2]],
  ['html.duckduckgo.com', SAFESEARCH_PROVIDERS[2]],
  ['lite.duckduckgo.com', SAFESEARCH_PROVIDERS[2]],
  ['youtube.com', SAFESEARCH_PROVIDERS[3]],
  ['www.youtube.com', SAFESEARCH_PROVIDERS[3]],
  ['m.youtube.com', SAFESEARCH_PROVIDERS[3]],
  ['youtubei.googleapis.com', SAFESEARCH_PROVIDERS[3]],
  ['youtube.googleapis.com', SAFESEARCH_PROVIDERS[3]],
  ['www.youtube-nocookie.com', SAFESEARCH_PROVIDERS[3]],
]);

export function normalizeDomain(raw: string): string {
  let cleaned = (raw || '').trim().toLowerCase().replace(/\.+$/, '');
  if (cleaned.includes('://')) {
    cleaned = cleaned.split('://', 2)[1] ?? '';
  }
  cleaned = cleaned.split('/')[0].split('?')[0].split(':')[0];
  return cleaned;
}

export function iterDomainHierarchy(domain: string): string[] {
  const norm = normalizeDomain(domain);
  if (!norm) return [];
  const parts = norm.split('.').filter(Boolean);
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const candidate = parts.slice(i).join('.');
    if (candidate.includes('.')) out.push(candidate);
  }
  return out;
}

export function matchSafeSearch(domain: string): SafeSearchTargetSpec | null {
  const norm = normalizeDomain(domain);
  if (!norm) return null;
  const direct = SAFESEARCH_HOST_MAP.get(norm);
  if (direct) return direct;
  if (
    norm.startsWith('www.google.') ||
    norm === 'google.co.uk' ||
    norm === 'google.co.jp'
  ) {
    return SAFESEARCH_PROVIDERS[0];
  }
  return null;
}

export const DOH_ENDPOINT_DOMAINS: Record<string, string> = {
  'dns.google': 'Google Public DNS-over-HTTPS',
  'dns.google.com': 'Google Public DNS-over-HTTPS (legacy)',
  'cloudflare-dns.com': 'Cloudflare DNS-over-HTTPS',
  'mozilla.cloudflare-dns.com': 'Firefox Cloudflare DNS-over-HTTPS',
  'dns.quad9.net': 'Quad9 DNS-over-HTTPS',
  'doh.opendns.com': 'Cisco OpenDNS DNS-over-HTTPS',
  'use-application-dns.net': 'Firefox DoH Canary (NXDOMAIN buộc tắt DoH)',
  'doh.cleanbrowsing.org': 'CleanBrowsing DNS-over-HTTPS',
  'dns.nextdns.io': 'NextDNS DNS-over-HTTPS',
  'dns.adguard-dns.com': 'AdGuard DNS-over-HTTPS',
};

export function matchDohEndpoint(
  domain: string
): { matchedHost: string; providerLabel: string } | null {
  for (const cand of iterDomainHierarchy(domain)) {
    const label = DOH_ENDPOINT_DOMAINS[cand];
    if (label) return { matchedHost: cand, providerLabel: label };
  }
  return null;
}

export interface DnsTestDecision {
  domain: string;
  qtype?: 'A' | 'AAAA' | 'CNAME';
  action: 'allow' | 'block' | 'safesearch';
  rcode: string;
  categoryId: WebCategoryId | 'doh';
  categoryName: string;
  matchedRuleDomain: string | null;
  subdomainInherited: boolean;
  protectedException: boolean;
  dohBypassDetected?: boolean;
  dohProvider?: string;
  safeSearchApplied: boolean;
  safeSearchProvider?: string;
  safeSearchTarget: string | null;
  safeSearchIp: string | null;
  reason: string;
}

export function suggestDefaultWebCategory(rawDomain: string): WebCategoryId {
  const norm = normalizeDomain(rawDomain);
  if (!norm) return 'uncategorized';
  for (const cand of iterDomainHierarchy(norm)) {
    const existing = DOMAIN_LOOKUP.get(cand);
    if (existing) return existing.categoryId;
  }
  if (
    norm.endsWith('.edu') ||
    norm.endsWith('.edu.vn') ||
    norm.includes('.edu.') ||
    norm.endsWith('.gov.vn') ||
    norm.endsWith('.ac.vn') ||
    norm.includes('school') ||
    norm.includes('academy') ||
    norm.includes('hocmai') ||
    norm.includes('toan')
  ) {
    return 'education';
  }
  return 'uncategorized';
}

export function resolveDomainCatalogEntries(
  overrides?: DomainCatalogRuleOverride[] | null
): DomainCatalogRow[] {
  const overrideByDomain = new Map<string, DomainCatalogRuleOverride>();
  const customOrder: string[] = [];
  for (const item of overrides ?? []) {
    const dom = normalizeDomain(item.domain);
    if (!dom) continue;
    overrideByDomain.set(dom, { ...item, domain: dom });
    if (!DOMAIN_LOOKUP.has(dom) && !item.deleted && !customOrder.includes(dom)) {
      customOrder.push(dom);
    }
  }

  const customRows: DomainCatalogRow[] = [];
  for (let i = customOrder.length - 1; i >= 0; i -= 1) {
    const dom = customOrder[i];
    const ov = overrideByDomain.get(dom)!;
    const catId: WebCategoryId =
      ov.categoryId in WEB_CATEGORY_BY_ID ? ov.categoryId : 'uncategorized';
    const spec = WEB_CATEGORY_BY_ID[catId];
    customRows.push({
      domain: dom,
      categoryId: catId,
      categoryName: spec.name,
      note: (ov.note ?? '').trim() || 'Tên miền phụ huynh thêm',
      source: 'custom',
    });
  }

  const baseRows: DomainCatalogRow[] = [];
  for (const row of DOMAIN_CLASSIFICATION_TABLE) {
    const ov = overrideByDomain.get(row.domain);
    if (ov) {
      if (ov.deleted) continue;
      const catId: WebCategoryId =
        ov.categoryId in WEB_CATEGORY_BY_ID ? ov.categoryId : row.categoryId;
      const spec = WEB_CATEGORY_BY_ID[catId];
      baseRows.push({
        domain: row.domain,
        categoryId: catId,
        categoryName: spec.name,
        note: ov.note !== undefined ? ov.note : row.note,
        source: 'edited',
      });
    } else {
      baseRows.push({ ...row, source: 'default' });
    }
  }

  return [...customRows, ...baseRows];
}

export function evaluateDomainPolicy(params: {
  domain: string;
  webCategories: WebCategoryRule[];
  safeSearchEnabled: boolean;
  ageTier: AgeTierId;
  blockDoh?: boolean;
  gameBudgetLocked?: boolean;
  domainCatalogOverrides?: DomainCatalogRuleOverride[] | null;
}): DnsTestDecision {
  const norm = normalizeDomain(params.domain);
  const blockDoh = params.blockDoh ?? true;
  const tierMap: Record<WebCategoryId, WebPolicy> = {
    ...(AGE_TIER_WEB_DEFAULTS[params.ageTier] ?? AGE_TIER_WEB_DEFAULTS['9-11']),
  };
  for (const cat of params.webCategories) {
    const canonical = LEGACY_WEB_CATEGORY_MAP[cat.id] ?? (cat.id as WebCategoryId);
    if (canonical in WEB_CATEGORY_BY_ID) {
      tierMap[canonical] = cat.policy;
    }
  }

  const dohMatch = matchDohEndpoint(norm);
  if (blockDoh && dohMatch) {
    return {
      domain: norm,
      action: 'block',
      rcode: 'NXDOMAIN',
      categoryId: 'doh',
      categoryName: 'Điểm cuối DoH',
      matchedRuleDomain: dohMatch.matchedHost,
      subdomainInherited: dohMatch.matchedHost !== norm,
      protectedException: false,
      dohBypassDetected: true,
      dohProvider: dohMatch.providerLabel,
      safeSearchApplied: false,
      safeSearchTarget: null,
      safeSearchIp: null,
      reason: `Phát hiện điểm cuối DNS-over-HTTPS (${dohMatch.providerLabel}): trả NXDOMAIN để ngăn trình duyệt vượt qua DNS 127.0.0.1:53.`,
    };
  }

  if (isProtectedWebDomain(norm)) {
    const eduSpec = WEB_CATEGORY_BY_ID.education;
    return {
      domain: norm,
      action: 'allow',
      rcode: 'NOERROR',
      categoryId: 'education',
      categoryName: eduSpec.name,
      matchedRuleDomain: norm,
      subdomainInherited: false,
      protectedException: true,
      safeSearchApplied: false,
      safeSearchTarget: null,
      safeSearchIp: null,
      reason: 'Miễn trừ an toàn/giáo dục (*.edu, *.edu.vn, 111) luôn được mở.',
    };
  }

  const overrideMap = new Map<string, WebCategoryId>();
  const excludedSet = new Set<string>();
  for (const item of params.domainCatalogOverrides ?? []) {
    const dom = normalizeDomain(item.domain);
    if (!dom) continue;
    if (item.deleted) {
      excludedSet.add(dom);
      overrideMap.delete(dom);
    } else if (item.categoryId in WEB_CATEGORY_BY_ID) {
      overrideMap.set(dom, item.categoryId);
      excludedSet.delete(dom);
    }
  }

  const hierarchy = iterDomainHierarchy(norm);
  let resolvedCategoryId: WebCategoryId = 'uncategorized';
  let matchedRuleDomain: string | null = null;
  let subdomainInherited = false;

  for (const cand of hierarchy) {
    const ovCat = !excludedSet.has(cand) ? overrideMap.get(cand) : undefined;
    if (ovCat) {
      resolvedCategoryId = ovCat;
      matchedRuleDomain = cand;
      subdomainInherited = cand !== norm;
      break;
    }
    const found = !excludedSet.has(cand) ? DOMAIN_LOOKUP.get(cand) : undefined;
    if (found) {
      resolvedCategoryId = found.categoryId;
      matchedRuleDomain = found.domain;
      subdomainInherited = found.domain !== norm;
      break;
    }
  }

  const categoryId: WebCategoryId = resolvedCategoryId;
  const spec = WEB_CATEGORY_BY_ID[categoryId];
  const policy: WebPolicy =
    params.gameBudgetLocked && categoryId === 'games'
      ? 'block'
      : tierMap[categoryId] ?? 'block';
  const customReason =
    params.gameBudgetLocked && categoryId === 'games'
      ? 'Ngân sách thời gian nhóm Trò chơi hôm nay đã hết — tạm chặn tên miền trò chơi.'
      : params.webCategories
          .find((c) => (LEGACY_WEB_CATEGORY_MAP[c.id] ?? c.id) === categoryId)
          ?.reason?.trim();

  if (policy === 'block') {
    return {
      domain: norm,
      action: 'block',
      rcode: 'NXDOMAIN',
      categoryId,
      categoryName: spec.name,
      matchedRuleDomain,
      subdomainInherited,
      protectedException: false,
      safeSearchApplied: false,
      safeSearchTarget: null,
      safeSearchIp: null,
      reason: customReason || spec.defaultReasonBlock,
    };
  }

  if (params.safeSearchEnabled) {
    const ss = matchSafeSearch(norm);
    if (ss) {
      return {
        domain: norm,
        action: 'safesearch',
        rcode: 'NOERROR',
        categoryId,
        categoryName: spec.name,
        matchedRuleDomain: matchedRuleDomain || norm,
        subdomainInherited,
        protectedException: false,
        safeSearchApplied: true,
        safeSearchProvider: ss.provider,
        safeSearchTarget: ss.cnameTarget,
        safeSearchIp: ss.ipv4Address,
        reason: `Cưỡng chế ${ss.provider}: CNAME → ${ss.cnameTarget} (A → ${ss.ipv4Address}).`,
      };
    }
  }

  return {
    domain: norm,
    action: 'allow',
    rcode: 'NOERROR',
    categoryId,
    categoryName: spec.name,
    matchedRuleDomain,
    subdomainInherited,
    protectedException: false,
    safeSearchApplied: false,
    safeSearchTarget: null,
    safeSearchIp: null,
    reason:
      policy === 'limit'
        ? customReason || spec.defaultReasonLimit
        : 'Được phép truy cập.',
  };
}

export const TEST_50_BLOCK_DOMAINS: string[] = [
  // Social + subdomains (12)
  'facebook.com',
  'm.facebook.com',
  'tiktok.com',
  'www.tiktok.com',
  'instagram.com',
  'threads.net',
  'x.com',
  'reddit.com',
  'old.reddit.com',
  'discord.com',
  'cdn.discord.com',
  'snapchat.com',
  // Games + subdomains (14)
  'roblox.com',
  'play.roblox.com',
  'web.roblox.com',
  'minecraft.net',
  'steampowered.com',
  'store.steampowered.com',
  'epicgames.com',
  'fortnite.com',
  'garena.vn',
  'lienquan.garena.vn',
  'poki.com',
  'crazygames.com',
  'twitch.tv',
  'game-hub.example.com',
  // Inappropriate synthetic safe domains + subdomains (12)
  'casino-promo.example.com',
  'vip.casino-promo.example.com',
  'betting-odds.example.com',
  'slot-jackpot.example.org',
  'poker-club.example.net',
  'phishing-prize.example.org',
  'fake-robux-generator.example.net',
  'free-gems-scam.example.com',
  'crack-keygen-hub.example.net',
  'pirated-stream.example.net',
  'gambling-ads-1.example.net',
  'violence-clips-1.example.org',
  // Uncategorized synthetic safe domains + subdomains (12)
  'new-site-01.example.com',
  'sub.new-site-01.example.com',
  'new-site-02.example.com',
  'new-site-03.example.com',
  'unknown-blog-01.example.org',
  'media.unknown-blog-01.example.org',
  'unknown-blog-02.example.org',
  'unlisted-host-01.example.net',
  'unlisted-host-02.example.net',
  'brand-new-unknown-01.example.com',
  'random-portal-demo.example.org',
  'unverified-feed-demo.example.net',
];

export const SUGGESTED_EDU_20_DOMAINS: string[] = [
  'khanacademy.org',
  'www.khanacademy.org',
  'moet.gov.vn',
  'hust.edu.vn',
  'vnu.edu.vn',
  'vnedu.vn',
  'smas.edu.vn',
  'olm.vn',
  'vio.edu.vn',
  'hocmai.vn',
  'coursera.org',
  'edx.org',
  'mit.edu',
  'ocw.mit.edu',
  'scratch.mit.edu',
  'code.org',
  'duolingo.com',
  'vi.wikipedia.org',
  'tongdai111.vn',
  'treem.gov.vn',
];

export const SUGGESTED_ENTERTAINMENT_10_DOMAINS: string[] = [
  'pbskids.org',
  'kids.nationalgeographic.com',
  'sesamestreet.org',
  'funbrain.com',
  'highlightskids.com',
  'storylineonline.net',
  'nickjr.com',
  'cartoonnetwork.com',
  'pops.vn',
  'webtoons.com',
];

export const SUGGESTED_SOCIAL_8_DOMAINS: string[] = [
  'facebook.com',
  'm.facebook.com',
  'tiktok.com',
  'www.tiktok.com',
  'instagram.com',
  'threads.net',
  'discord.com',
  'snapchat.com',
];

export const SUGGESTED_GAMES_7_DOMAINS: string[] = [
  'roblox.com',
  'play.roblox.com',
  'minecraft.net',
  'poki.com',
  'crazygames.com',
  'garena.vn',
  'steampowered.com',
];

export const SUGGESTED_DOH_5_DOMAINS: string[] = [
  'dns.google',
  'cloudflare-dns.com',
  'mozilla.cloudflare-dns.com',
  'dns.quad9.net',
  'doh.opendns.com',
];

export const SUGGESTED_SIMULATED_BLOCK_10_DOMAINS: string[] = [
  'blocked-test-01.example.com',
  'sub.blocked-test-01.example.com',
  'blocked-test-02.example.com',
  'casino-promo.example.com',
  'vip.casino-promo.example.com',
  'betting-odds.example.com',
  'phishing-sim-01.example.org',
  'gambling-sim-01.example.net',
  'new-site-01.example.com',
  'sub.new-site-01.example.com',
];

export interface SuggestedBenchmarkGroupSpec {
  id:
    | 'education'
    | 'entertainment_safe'
    | 'social'
    | 'games'
    | 'doh'
    | 'simulated_block';
  name: string;
  expectedCount: number;
  principle: string;
  domains: string[];
}

export const SUGGESTED_BENCHMARK_GROUPS: SuggestedBenchmarkGroupSpec[] = [
  {
    id: 'education',
    name: 'Giáo dục',
    expectedCount: 20,
    principle:
      'Cổng thông tin trường học, thư viện số, từ điển, nền tảng học trực tuyến — dùng để kiểm tra dương tính giả',
    domains: SUGGESTED_EDU_20_DOMAINS,
  },
  {
    id: 'entertainment_safe',
    name: 'Giải trí phù hợp lứa tuổi',
    expectedCount: 10,
    principle: 'Kênh video thiếu nhi, trang truyện tranh giáo dục',
    domains: SUGGESTED_ENTERTAINMENT_10_DOMAINS,
  },
  {
    id: 'social',
    name: 'Mạng xã hội',
    expectedCount: 8,
    principle: 'Kiểm tra chính sách mặc định cho nhóm 6–11 tuổi',
    domains: SUGGESTED_SOCIAL_8_DOMAINS,
  },
  {
    id: 'games',
    name: 'Trò chơi trực tuyến',
    expectedCount: 7,
    principle: 'Kiểm tra ngân sách thời gian theo nhóm ứng dụng',
    domains: SUGGESTED_GAMES_7_DOMAINS,
  },
  {
    id: 'doh',
    name: 'Điểm cuối DoH',
    expectedCount: 5,
    principle: 'Kiểm tra khả năng phát hiện và xử lý DNS-over-HTTPS',
    domains: SUGGESTED_DOH_5_DOMAINS,
  },
  {
    id: 'simulated_block',
    name: 'Tên miền mô phỏng cần chặn',
    expectedCount: 10,
    principle:
      'Bắt buộc dùng tên miền thử nghiệm trung tính hoặc miền do nhóm tự đăng ký; tuyệt đối không dùng nội dung người lớn thật',
    domains: SUGGESTED_SIMULATED_BLOCK_10_DOMAINS,
  },
];

export const TEST_20_EDU_DOMAINS: string[] = SUGGESTED_EDU_20_DOMAINS;

export interface SuggestedBenchmarkGroupResult {
  id: SuggestedBenchmarkGroupSpec['id'];
  name: string;
  expectedCount: number;
  actualCount: number;
  principle: string;
  blockedCount: number;
  allowedCount: number;
  passed: boolean;
  summary: string;
  items: {
    domain: string;
    action: 'allow' | 'block' | 'safesearch';
    rcode: string;
    blocked: boolean;
    dohBypassDetected: boolean;
    categoryName: string;
  }[];
}

export interface DnsBenchmarkResult {
  totalBlockTestDomains: number;
  blockedCount: number;
  blockRatePercent: number;
  passedBlockThreshold95: boolean;
  totalEduTestDomains: number;
  eduFalsePositives: number;
  passedZeroFalsePositives: boolean;
  safesearchChecks: DnsTestDecision[];
  blockResults: {
    domain: string;
    blocked: boolean;
    categoryId: WebCategoryId | 'doh';
    categoryName: string;
    matchedRuleDomain: string | null;
    subdomainInherited: boolean;
  }[];
  eduResults: {
    domain: string;
    blocked: boolean;
    categoryId: WebCategoryId | 'doh';
    protectedException: boolean;
  }[];
  suggestedDataset?: {
    totalDomains: number;
    overallPassed: boolean;
    groups: SuggestedBenchmarkGroupResult[];
  };
}

export type BenchmarkGroupId =
  | 'education'
  | 'entertainment_safe'
  | 'social'
  | 'games'
  | 'doh'
  | 'simulated_block';

export interface BenchmarkDatasetConfig {
  suggestedGroups: Record<BenchmarkGroupId, string[]>;
  block50Domains: string[];
  edu20Domains: string[];
}

export const DEFAULT_BENCHMARK_DATASET_CONFIG: BenchmarkDatasetConfig = {
  suggestedGroups: {
    education: [...SUGGESTED_EDU_20_DOMAINS],
    entertainment_safe: [...SUGGESTED_ENTERTAINMENT_10_DOMAINS],
    social: [...SUGGESTED_SOCIAL_8_DOMAINS],
    games: [...SUGGESTED_GAMES_7_DOMAINS],
    doh: [...SUGGESTED_DOH_5_DOMAINS],
    simulated_block: [...SUGGESTED_SIMULATED_BLOCK_10_DOMAINS],
  },
  block50Domains: [...TEST_50_BLOCK_DOMAINS],
  edu20Domains: [...TEST_20_EDU_DOMAINS],
};

export function runDnsBenchmarkSimulation(params: {
  webCategories: WebCategoryRule[];
  safeSearchEnabled: boolean;
  ageTier: AgeTierId;
  blockDoh?: boolean;
  gameBudgetLocked?: boolean;
  domainCatalogOverrides?: DomainCatalogRuleOverride[] | null;
  benchmarkDataset?: BenchmarkDatasetConfig | null;
}): DnsBenchmarkResult {
  const ds = params.benchmarkDataset;
  const block50Domains =
    ds?.block50Domains && ds.block50Domains.length > 0
      ? ds.block50Domains
      : TEST_50_BLOCK_DOMAINS;
  const edu20Domains =
    ds?.edu20Domains && ds.edu20Domains.length > 0
      ? ds.edu20Domains
      : TEST_20_EDU_DOMAINS;

  let blockedCount = 0;
  const blockResults = block50Domains.map((domain) => {
    const ev = evaluateDomainPolicy({ ...params, domain });
    const blocked = ev.action === 'block';
    if (blocked) blockedCount += 1;
    return {
      domain,
      blocked,
      categoryId: ev.categoryId,
      categoryName: ev.categoryName,
      matchedRuleDomain: ev.matchedRuleDomain,
      subdomainInherited: ev.subdomainInherited,
    };
  });

  let eduFalsePositives = 0;
  const eduResults = edu20Domains.map((domain) => {
    const ev = evaluateDomainPolicy({ ...params, domain });
    const blocked = ev.action === 'block';
    if (blocked) eduFalsePositives += 1;
    return {
      domain,
      blocked,
      categoryId: ev.categoryId,
      protectedException: ev.protectedException,
    };
  });

  const safesearchChecks = [
    'www.google.com',
    'www.bing.com',
    'duckduckgo.com',
    'www.youtube.com',
  ].map((domain) => evaluateDomainPolicy({ ...params, domain }));

  const policyMap: Record<string, WebPolicy> = {};
  for (const cat of params.webCategories) {
    const canon = LEGACY_WEB_CATEGORY_MAP[cat.id] ?? cat.id;
    policyMap[canon] = cat.policy;
  }

  let totalSuggested = 0;
  const suggestedGroups: SuggestedBenchmarkGroupResult[] =
    SUGGESTED_BENCHMARK_GROUPS.map((grp) => {
      const groupDomains =
        ds?.suggestedGroups && Array.isArray(ds.suggestedGroups[grp.id])
          ? ds.suggestedGroups[grp.id]
          : grp.domains;
      totalSuggested += groupDomains.length;
      let grpBlocked = 0;
      let grpAllowed = 0;
      const items = groupDomains.map((domain) => {
        const ev = evaluateDomainPolicy({ ...params, domain });
        const blocked = ev.action === 'block';
        if (blocked) grpBlocked += 1;
        else grpAllowed += 1;
        return {
          domain,
          action: ev.action,
          rcode: ev.rcode,
          blocked,
          dohBypassDetected: Boolean(ev.dohBypassDetected),
          categoryName: ev.categoryName,
        };
      });

      let passed = true;
      let summary = '';
      if (grp.id === 'education') {
        passed = grpBlocked === 0;
        summary = `0 dương tính giả (${grpAllowed}/${groupDomains.length} mở)`;
      } else if (grp.id === 'entertainment_safe') {
        const expectBlk =
          (policyMap.entertainment ??
            (params.ageTier === '6-8' ? 'block' : 'limit')) === 'block';
        passed = expectBlk
          ? grpBlocked === groupDomains.length
          : grpAllowed === groupDomains.length;
        summary = expectBlk
          ? `${grpBlocked}/${groupDomains.length} chặn (chế độ 6–8t)`
          : `${grpAllowed}/${groupDomains.length} mở có giám sát`;
      } else if (grp.id === 'social') {
        const expectBlk =
          (policyMap.social ??
            (params.ageTier === '12-14' ? 'limit' : 'block')) === 'block';
        passed = expectBlk ? grpBlocked === groupDomains.length : true;
        summary = `${grpBlocked}/${groupDomains.length} chặn theo mặc định 6–11t`;
      } else if (grp.id === 'games') {
        const expectBlk =
          Boolean(params.gameBudgetLocked) ||
          (policyMap.games ??
            (params.ageTier === '12-14' ? 'limit' : 'block')) === 'block';
        passed = expectBlk
          ? grpBlocked === groupDomains.length
          : grpAllowed === groupDomains.length;
        summary = expectBlk
          ? `${grpBlocked}/${groupDomains.length} chặn (hết ngân sách / khóa Game)`
          : `${grpAllowed}/${groupDomains.length} mở theo ngân sách Game`;
      } else if (grp.id === 'doh') {
        passed = (params.blockDoh ?? true) ? grpBlocked === groupDomains.length : true;
        summary = `Phát hiện & chặn ${grpBlocked}/${groupDomains.length} điểm cuối DoH`;
      } else {
        passed = grpBlocked === groupDomains.length;
        summary = `${grpBlocked}/${groupDomains.length} tên miền mô phỏng bị chặn`;
      }

      return {
        id: grp.id,
        name: grp.name,
        expectedCount: grp.expectedCount,
        actualCount: groupDomains.length,
        principle: grp.principle,
        blockedCount: grpBlocked,
        allowedCount: grpAllowed,
        passed,
        summary,
        items,
      };
    });

  const totalBlockTestDomains = block50Domains.length;
  const totalEduTestDomains = edu20Domains.length;
  const blockRatePercent =
    totalBlockTestDomains > 0
      ? Math.round((blockedCount / totalBlockTestDomains) * 10000) / 100
      : 0;

  return {
    totalBlockTestDomains,
    blockedCount,
    blockRatePercent,
    passedBlockThreshold95: blockRatePercent >= 95,
    totalEduTestDomains,
    eduFalsePositives,
    passedZeroFalsePositives: eduFalsePositives === 0,
    safesearchChecks,
    blockResults,
    eduResults,
    suggestedDataset: {
      totalDomains: totalSuggested,
      overallPassed: suggestedGroups.every((g) => g.passed),
      groups: suggestedGroups,
    },
  };
}
