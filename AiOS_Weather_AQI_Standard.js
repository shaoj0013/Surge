// Developed by Hackl0us (https://github.com/hackl0us)

// STEP 1: 前往 https://aqicn.org/data-platform/token/ 申请 API Token（请勿将真实 Token 提交到公开仓库）
// 通过 Surge 脚本参数 argument=<YOUR_TOKEN> 传入，或写入持久化存储键 aqicn_token
const aqicnToken = (
	(typeof $argument === 'string' && $argument.trim()) ||
	(typeof $persistentStore !== 'undefined' && $persistentStore.read('aqicn_token')) ||
	''
).trim()

// STEP 2: 参考下方配置片段，在代理工具的配置文件中添加对应的配置。注意将 <YOUR_TOKEN> 替换为你的 aqicnToken
/*
	[Script]
	AQI-US = type=http-response, pattern=https://weather-data.apple.com/v1/weather/[\w-]+/[0-9]+\.[0-9]+/[0-9]+\.[0-9]+\?, requires-body=true, argument=<YOUR_TOKEN>, script-path=https://raw.githubusercontent.com/shaoj0013/Surge/main/AiOS_Weather_AQI_Standard.js

	[MITM]
	hostname = weather-data.apple.com
*/

const AirQualityStandard = {
	US: 'EPA_NowCast.1'
}

const AirQualityLevel = {
	GOOD: 1,
	MODERATE: 2,
	UNHEALTHY_FOR_SENSITIVE: 3,
	UNHEALTHY: 4,
	VERY_UNHEALTHY: 5,
	HAZARDOUS: 6
}

const coordRegex = /https:\/\/weather-data\.apple\.com\/v1\/weather\/[\w-]+\/([0-9]+\.[0-9]+)\/([0-9]+\.[0-9]+)\?/

function classifyAirQualityLevel(aqiIndex) {
	if (typeof aqiIndex !== 'number' || !Number.isFinite(aqiIndex) || aqiIndex < 0) {
		return undefined;
	}
	if (aqiIndex <= 50) {
		return AirQualityLevel.GOOD;
	} else if (aqiIndex <= 100) {
		return AirQualityLevel.MODERATE;
	} else if (aqiIndex <= 150) {
		return AirQualityLevel.UNHEALTHY_FOR_SENSITIVE;
	} else if (aqiIndex <= 200) {
		return AirQualityLevel.UNHEALTHY;
	} else if (aqiIndex <= 300) {
		return AirQualityLevel.VERY_UNHEALTHY;
	}
	return AirQualityLevel.HAZARDOUS;
}

function modifyWeatherResp(weatherRespBody, aqicnRespBody) {
	const weatherRespJson = JSON.parse(weatherRespBody)
	const aqicnRespJson = JSON.parse(aqicnRespBody)
	if (!aqicnRespJson || aqicnRespJson.status !== 'ok' || !aqicnRespJson.data || !aqicnRespJson.data.city) {
		return weatherRespBody
	}
	weatherRespJson.air_quality = constructAirQuailityNode(aqicnRespJson.data)
	return JSON.stringify(weatherRespJson)
}

function getPrimaryPollutant(pollutant) {
	switch (pollutant) {
		case 'co':
			return 'CO';
		case 'so2':
			return 'SO2';
		case 'no2':
			return 'NO2';
		case 'pm25':
			return 'PM2.5';
		case 'pm10':
			return 'PM10';
		case 'o3':
			return 'OZONE';
		default:
			return "OTHER";
	}
}

function constructAirQuailityNode(aqicnData) {
	const iaqi = aqicnData.iaqi || {}
	const now = new Date()
	const airQualityNode = {
		"source": aqicnData.city.name,
		"learnMoreURL": aqicnData.city.url + '/cn',
		"isSignificant": true,
		"airQualityCategoryIndex": classifyAirQualityLevel(aqicnData.aqi),
		"airQualityScale": AirQualityStandard.US,
		"airQualityIndex": aqicnData.aqi,
		"pollutants": {
			"CO": { "name": "CO", "amount": iaqi.co?.v ?? -1, "unit": "μg/m3" },
			"SO2": { "name": "SO2", "amount": iaqi.so2?.v ?? -1, "unit": "μg/m3" },
			"NO2": { "name": "NO2", "amount": iaqi.no2?.v ?? -1, "unit": "μg/m3" },
			"PM2.5": { "name": "PM2.5", "amount": iaqi.pm25?.v ?? -1, "unit": "μg/m3" },
			"OZONE": { "name": "OZONE", "amount": iaqi.o3?.v ?? -1, "unit": "μg/m3" },
			"PM10": { "name": "PM10", "amount": iaqi.pm10?.v ?? -1, "unit": "μg/m3" }
		},
		"metadata": {
			"reported_time": aqicnData.time?.v ?? 0,
			"longitude": aqicnData.city.geo?.[1] ?? 0,
			"provider_name": "aqicn.org",
			"expire_time": roundHours(new Date(now.getTime()), 'up'),
			"provider_logo": "https://i.loli.net/2020/12/27/UqW23eZLFAIbxGV.png",
			"read_time": roundHours(new Date(now.getTime()), 'down'),
			"latitude": aqicnData.city.geo?.[0] ?? 0,
			"v": 1,
			"language": "",
			"data_source": 0
		},
		"name": "AirQuality",
		"primaryPollutant": getPrimaryPollutant(aqicnData.dominentpol)
	}
	return airQualityNode
}

function roundHours(time, method) {
	const d = new Date(time.getTime())
	if (method === 'up') {
		d.setHours(d.getHours() + 1, 0, 0, 0);
	} else if (method === 'down') {
		d.setMinutes(0, 0, 0);
	} else {
		console.log("Error rounding method");
	}
	return Math.floor(d.getTime() / 1000);
}

const coordMatch = ($request.url || '').match(coordRegex)
if (!coordMatch) {
	$done({})
} else if (!aqicnToken) {
	console.log("Missing aqicnToken (pass via argument=<TOKEN> or $persistentStore key 'aqicn_token')")
	$done({ body: $response.body })
} else {
	const [, lat, lng] = coordMatch
	$httpClient.get(`https://api.waqi.info/feed/geo:${lat};${lng}/?token=${encodeURIComponent(aqicnToken)}`, function (error, _response, data) {
		if (error || !data) {
			$done({ body: $response.body })
			return
		}
		try {
			const body = modifyWeatherResp($response.body, data)
			$done({ body })
		} catch (e) {
			console.log(`AQI parse error: ${e.message}`)
			$done({ body: $response.body })
		}
	});
}
