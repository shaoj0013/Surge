/**
 * Surge 策略组自动切换脚本 (多组批量版)
 */

// === 用户配置区 ===
// 将所有需要参与闲忙时切换的策略组名称放进这个数组里
const GROUP_NAMES = [
  'Netflix',
  'Disney Plus',
  'Max',
  'Twitter',
  'YouTube',
  'Telegram',
  'TikTok'
];

const PEAK_NODE = '美国B节点';      // 晚高峰切换到的节点
const OFF_PEAK_NODE = '日本节点';  // 闲时切换到的节点
// ===================

const currentHour = new Date().getHours();
// 晚高峰时间：大于等于 20 点（20:00-23:59）或 小于 2 点（00:00-01:59）
const isPeak = (currentHour >= 20 || currentHour < 2);

const targetNode = isPeak ? PEAK_NODE : OFF_PEAK_NODE;
const timeLabel = isPeak ? '晚高峰' : '闲时';

// 核心 API：遍历数组，批量执行 Surge 策略组切换并校验返回结果
const succeeded = [];
const failed = [];
GROUP_NAMES.forEach(group => {
  const ok = $surge.setSelectGroupPolicy(group, targetNode);
  if (ok) {
    succeeded.push(group);
  } else {
    failed.push(group);
  }
});

// 记录日志并按真实结果发送汇总通知
if (failed.length === 0) {
  console.log(`[线路自动切换] 当前时间 ${currentHour}:00 (${timeLabel})，已将 ${succeeded.length} 个策略组切换至节点: ${targetNode}`);
  $notification.post("线路自动切换完毕", `当前时段: ${timeLabel}`, `已成功将 ${succeeded.slice(0, 3).join(', ')} 等 ${succeeded.length} 个组切换至: ${targetNode}`);
} else {
  console.log(`[线路自动切换] 当前时间 ${currentHour}:00 (${timeLabel})，成功 ${succeeded.length}/${GROUP_NAMES.length}，失败组: ${failed.join(', ')} (目标节点: ${targetNode})`);
  $notification.post("线路自动切换部分失败", `当前时段: ${timeLabel} · 目标: ${targetNode}`, `成功 ${succeeded.length}/${GROUP_NAMES.length}，失败: ${failed.join(', ')}`);
}

$done();
