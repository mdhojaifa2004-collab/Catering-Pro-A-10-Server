import 'dotenv/config';

const getEnvValue = (key: string) => {
    const value = process.env[key];
    return value;
}
export const getGeminiKey = () => {
    const values = {
        gemini_api_key: getEnvValue('GEMINI_API_KEY'),
        gemini_ai_model: getEnvValue('GEMINI_AI_MODEL')
    }
    return values.gemini_api_key;
}
