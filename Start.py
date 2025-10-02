from Metasploit import *
import numpy as np


NUM_EPISODES = 100
if __name__ == '__main__':
    target = '192.168.79.129'
    env = Environment(target)
    agent = Agent(target, env.state_space, env.action_space)
    q_chart = np.zeros(env.q_space)

    for episode in range(NUM_EPISODES):
        agent.state = env.reset()  # 重置环境，获取初始状态
        done = False  # 标志变量，表示本回合是否结束

        while not done:
            # ε-greedy策略选择动作
            action, current_state = agent.select_action()
            env.step(action, current_state)

            # 执行动作，观察环境返回的奖励和下一个状态
            next_state, reward, done = env.step(action)
            agent.observe(next_state, reward, done)
